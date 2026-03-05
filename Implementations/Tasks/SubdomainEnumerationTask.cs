using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Enumerates subdomains for a target domain.
/// Uses subfinder first and falls back to sublist3r when subfinder fails.
/// </summary>
public sealed class SubdomainEnumerationTask : TaskBase
{
    private const string SubfinderToolId = "subfinder-subdomain-tool";
    private const string Sublist3rToolId = "sublist3r-subdomain-tool";

    private static readonly Regex DomainRegex = new(
        @"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$",
        RegexOptions.Compiled);

    public SubdomainEnumerationTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "subdomain-enumeration-task",
        Name: "Subdomain Enumeration Task",
        Category: "reconnaissance",
        Description: "Enumerates subdomains using subfinder with sublist3r fallback.",
        RequiredContextKeys: [],
        SuccessCriteria:
        [
            "Target domain is normalized and tested.",
            "At least one subdomain tool executes successfully."
        ],
        FailureCriteria:
        [
            "Target domain cannot be determined from inputs.",
            "Both subfinder and sublist3r fail to execute."
        ],
        AllowedToolIds: [SubfinderToolId, Sublist3rToolId],
        Impact: ImpactLevel.Passive,
        MaxToolRetries: 0,
        MaxDuration: TimeSpan.FromMinutes(15));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        var domain = ResolveDomain(request.Inputs);
        if (string.IsNullOrWhiteSpace(domain))
        {
            error = "Missing required input for subdomain task: provide 'domain' or a valid URL in 'url'.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    protected override async Task<TaskRunResult> ExecuteCoreAsync(
        TaskRunRequest request,
        AgentContext context,
        TaskEvidenceRecord evidenceRecord,
        CorrelationIds ids,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        var subfinderTool = GetAllowedTool(SubfinderToolId, ids);
        var sublist3rTool = GetAllowedTool(Sublist3rToolId, ids);
        if (subfinderTool is null || sublist3rTool is null)
        {
            var missing = subfinderTool is null && sublist3rTool is null
                ? $"{SubfinderToolId}, {Sublist3rToolId}"
                : subfinderTool is null
                    ? SubfinderToolId
                    : Sublist3rToolId;

            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted subdomain enumeration.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool(s) not registered: {missing}.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("subdomain-enumeration-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        var domain = ResolveDomain(request.Inputs);
        if (string.IsNullOrWhiteSpace(domain))
        {
            var domainErrorSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted subdomain enumeration.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "Could not resolve a valid target domain from request inputs.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("subdomain-enumeration-task", TaskRunStatus.Failed, evidenceRecord, domainErrorSummary, [], ids, startedAt);
        }

        evidenceRecord.AddDecision($"Resolved target domain '{domain}'.");
        Logger.Info($"SubdomainEnumerationTask: target domain='{domain}'.", ids);

        var toolInputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["domain"] = domain
        };

        if (request.Inputs.TryGetValue("timeoutSeconds", out var timeoutSeconds) && !string.IsNullOrWhiteSpace(timeoutSeconds))
            toolInputs["timeoutSeconds"] = timeoutSeconds;
        if (request.Inputs.TryGetValue("subfinderPath", out var subfinderPath) && !string.IsNullOrWhiteSpace(subfinderPath))
            toolInputs["subfinderPath"] = subfinderPath;
        if (request.Inputs.TryGetValue("sublist3rPath", out var sublist3rPath) && !string.IsNullOrWhiteSpace(sublist3rPath))
            toolInputs["sublist3rPath"] = sublist3rPath;

        ReportProgress(progress, "tool-start", $"Subdomain enumeration: running subfinder for '{domain}'.", ids);
        var subfinderResult = await subfinderTool.ExecuteAsync(
                new ToolRunRequest(subfinderTool.Metadata.ToolId, toolInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                context,
                cancellationToken)
            .ConfigureAwait(false);
        evidenceRecord.AddToolRun(subfinderResult);
        ReportProgress(progress, "tool-complete", $"Subfinder completed with status {subfinderResult.Status}.", ids);

        var usedFallback = false;
        var finalToolResult = subfinderResult;

        if (!subfinderResult.IsSuccess)
        {
            usedFallback = true;
            evidenceRecord.AddDecision($"Subfinder failed (status={subfinderResult.Status}); falling back to Sublist3r.");
            Logger.Warning($"SubdomainEnumerationTask: subfinder failed for '{domain}', using sublist3r fallback.", ids);

            ReportProgress(progress, "tool-start", $"Subdomain enumeration: running sublist3r fallback for '{domain}'.", ids);
            finalToolResult = await sublist3rTool.ExecuteAsync(
                    new ToolRunRequest(sublist3rTool.Metadata.ToolId, toolInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                    context,
                    cancellationToken)
                .ConfigureAwait(false);
            evidenceRecord.AddToolRun(finalToolResult);
            ReportProgress(progress, "tool-complete", $"Sublist3r completed with status {finalToolResult.Status}.", ids);
        }

        var merged = MergeSubdomains(subfinderResult, finalToolResult);
        var mergedJson = JsonSerializer.Serialize(merged);

        evidenceRecord.AddFact($"Subdomain enumeration target: {domain}");
        evidenceRecord.AddFact($"Subdomains discovered: {merged.Count}");
        if (usedFallback)
            evidenceRecord.AddFact("Fallback used: sublist3r");
        if (!finalToolResult.IsSuccess)
            evidenceRecord.AddFact($"Final tool status: {finalToolResult.Status}");

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("discovered_subdomains_json", mergedJson),
            ContextPatch.Set("subdomain_target_domain", domain),
            ContextPatch.Set("subdomain_count", merged.Count.ToString())
        };

        var status = finalToolResult.IsSuccess
            ? TaskRunStatus.Succeeded
            : TaskRunStatus.Failed;

        var summary = new TaskExecutionSummary(
            FinalStatus: status,
            WhatAttempted: $"Subdomain enumeration against '{domain}' using subfinder with sublist3r fallback.",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed: finalToolResult.IsSuccess
                ? $"Subdomain enumeration completed. Found {merged.Count} unique subdomain(s)." +
                  (usedFallback ? " Fallback tool was used." : string.Empty)
                : "Both subdomain tools failed to execute successfully.",
            RecommendedNextTasks: merged.Count > 0 ? ["web-crawl-task"] : [],
            ContextPatchProposals: contextPatches);

        if (!finalToolResult.IsSuccess)
            return BuildFailure("subdomain-enumeration-task", TaskRunStatus.Failed, evidenceRecord, summary, contextPatches, ids, startedAt);

        return BuildSuccess("subdomain-enumeration-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static List<string> MergeSubdomains(ToolRunResult first, ToolRunResult second)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddSubdomains(set, first);
        AddSubdomains(set, second);
        return set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void AddSubdomains(HashSet<string> target, ToolRunResult result)
    {
        if (result.ParsedData?.TryGetValue("subdomainsJson", out var rawJson) != true ||
            string.IsNullOrWhiteSpace(rawJson))
            return;

        try
        {
            var parsed = JsonSerializer.Deserialize<List<string>>(rawJson) ?? [];
            foreach (var subdomain in parsed.Where(s => !string.IsNullOrWhiteSpace(s)))
                target.Add(subdomain.Trim().TrimEnd('.').ToLowerInvariant());
        }
        catch
        {
            // Ignore malformed subdomain payloads from tools.
        }
    }

    private static string ResolveDomain(IReadOnlyDictionary<string, string> inputs)
    {
        if (inputs.TryGetValue("domain", out var domainRaw) && !string.IsNullOrWhiteSpace(domainRaw))
        {
            var domain = NormalizeDomain(domainRaw);
            if (IsValidDomain(domain))
                return domain;
        }

        if (inputs.TryGetValue("url", out var urlRaw) && !string.IsNullOrWhiteSpace(urlRaw))
        {
            var domain = NormalizeDomain(urlRaw);
            if (IsValidDomain(domain))
                return domain;
        }

        return string.Empty;
    }

    private static string NormalizeDomain(string raw)
    {
        var trimmed = raw.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return (uri.Host ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();

        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed
                .Replace("http://", string.Empty, StringComparison.OrdinalIgnoreCase)
                .Replace("https://", string.Empty, StringComparison.OrdinalIgnoreCase)
                .Split('/', StringSplitOptions.RemoveEmptyEntries)[0]
                .Trim()
                .TrimEnd('.')
                .ToLowerInvariant();
        }

        return trimmed.TrimEnd('.').ToLowerInvariant();
    }

    private static bool IsValidDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return false;
        if (IPAddress.TryParse(domain, out _))
            return false;
        return DomainRegex.IsMatch(domain);
    }
}
