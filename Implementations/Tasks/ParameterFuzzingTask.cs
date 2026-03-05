using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Runs parameter fuzzing across discovered parameter targets.
/// Uses wfuzz first and falls back to ffuf when wfuzz fails.
/// </summary>
public sealed class ParameterFuzzingTask : TaskBase
{
    private const string WfuzzToolId = "wfuzz-parameter-fuzz-tool";
    private const string FfufToolId = "ffuf-parameter-fuzz-tool";
    private const string SelectedTestPagesInputKey = "selected_test_pages_json";

    public ParameterFuzzingTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "parameter-fuzzing-task",
        Name: "Parameter Fuzzing Task",
        Category: "parameter-fuzzing",
        Description: "Fuzzes discovered parameters with wfuzz and falls back to ffuf when wfuzz fails.",
        RequiredContextKeys: [],
        SuccessCriteria:
        [
            "At least one parameter target is tested.",
            "Fuzzing findings are collected when detected."
        ],
        FailureCriteria:
        [
            "No parameter targets are available from prior investigation.",
            "All fuzzing attempts fail to execute."
        ],
        AllowedToolIds: [WfuzzToolId, FfufToolId],
        Impact: ImpactLevel.ActiveLow,
        MaxToolRetries: 0,
        MaxDuration: TimeSpan.FromMinutes(20));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        var targetsJson = context.Get("sql_parameter_targets_json");
        if (string.IsNullOrWhiteSpace(targetsJson) || targetsJson == "[]")
        {
            error = "No parameter targets available in context (sql_parameter_targets_json).";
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
        var effectiveInputs = AuthContextInputBuilder.BuildAuthenticatedInputs(
            request.Inputs,
            context,
            out var authCookiesUsed,
            out var authHeaderUsed);

        var wfuzzTool = GetAllowedTool(WfuzzToolId, ids);
        var ffufTool = GetAllowedTool(FfufToolId, ids);
        if (wfuzzTool is null || ffufTool is null)
        {
            var missing = wfuzzTool is null && ffufTool is null
                ? $"{WfuzzToolId}, {FfufToolId}"
                : wfuzzTool is null
                    ? WfuzzToolId
                    : FfufToolId;
            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted to run parameter fuzzing task.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool(s) not registered: {missing}.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("parameter-fuzzing-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        var rawTargets = DeserializeTargets(context.Get("sql_parameter_targets_json"));
        var hasSelectedPageFilter = TryGetSelectedPagesFilter(request.Inputs, out var selectedPages);
        if (hasSelectedPageFilter)
        {
            var before = rawTargets.Count;
            rawTargets = rawTargets
                .Where(t => IsTargetSelected(t.PageUrl, t.EndpointUrl, selectedPages))
                .ToList();
            evidenceRecord.AddDecision($"Selected-page filter active: kept {rawTargets.Count}/{before} fuzz target(s).");
        }
        var targets = rawTargets.ToList();

        var findings = new List<object>();

        var testedTargetCount = 0;
        var successTargetCount = 0;
        var failureTargetCount = 0;
        var findingCount = 0;
        var fallbackCount = 0;
        var wfuzzRuns = 0;
        var ffufRuns = 0;

        var cookieHeader = effectiveInputs.TryGetValue("cookies", out var inputCookies) && !string.IsNullOrWhiteSpace(inputCookies)
            ? inputCookies
            : string.Empty;
        var authHeader = effectiveInputs.TryGetValue("authHeader", out var inputAuthHeader) && !string.IsNullOrWhiteSpace(inputAuthHeader)
            ? inputAuthHeader
            : string.Empty;

        evidenceRecord.AddDecision(
            authCookiesUsed || authHeaderUsed
                ? "Parameter fuzzing inputs enriched with authenticated context."
                : "Parameter fuzzing running without authenticated context.");

        evidenceRecord.AddDecision($"Prepared {targets.Count} fuzz target(s) for testing.");

        foreach (var target in targets)
        {
            if (cancellationToken.IsCancellationRequested)
                break;

            testedTargetCount++;

            var baseInputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["url"] = target.UrlTemplate,
                ["parameterName"] = target.ParameterName,
                ["httpMethod"] = target.HttpMethod
            };

            if (!string.IsNullOrWhiteSpace(target.BodyTemplate))
                baseInputs["bodyTemplate"] = target.BodyTemplate;
            if (!string.IsNullOrWhiteSpace(cookieHeader))
                baseInputs["cookies"] = cookieHeader;
            if (!string.IsNullOrWhiteSpace(authHeader))
                baseInputs["authHeader"] = authHeader;
            if (request.Inputs.TryGetValue("wordlist", out var wordlist) && !string.IsNullOrWhiteSpace(wordlist))
                baseInputs["wordlist"] = wordlist;
            if (request.Inputs.TryGetValue("timeoutSeconds", out var timeoutSeconds) && !string.IsNullOrWhiteSpace(timeoutSeconds))
                baseInputs["timeoutSeconds"] = timeoutSeconds;

            if (request.Inputs.TryGetValue("wfuzzPath", out var wfuzzPath) && !string.IsNullOrWhiteSpace(wfuzzPath))
                baseInputs["wfuzzPath"] = wfuzzPath;
            if (request.Inputs.TryGetValue("ffufPath", out var ffufPath) && !string.IsNullOrWhiteSpace(ffufPath))
                baseInputs["ffufPath"] = ffufPath;

            Logger.Info(
                $"ParameterFuzzingTask: fuzzing endpoint='{target.EndpointUrl}' method={target.HttpMethod} param='{target.ParameterName}' with wfuzz.",
                ids);
            ReportProgress(progress, "tool-start",
                $"Parameter fuzzing: {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}' (wfuzz).", ids);

            var wfuzzResult = await wfuzzTool.ExecuteAsync(
                    new ToolRunRequest(wfuzzTool.Metadata.ToolId, baseInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                    context,
                    cancellationToken)
                .ConfigureAwait(false);

            evidenceRecord.AddToolRun(wfuzzResult);
            wfuzzRuns++;

            ToolRunResult finalResult = wfuzzResult;
            var usedFallback = false;

            if (!wfuzzResult.IsSuccess)
            {
                usedFallback = true;
                fallbackCount++;
                evidenceRecord.AddDecision(
                    $"wfuzz failed for '{target.ParameterName}' on '{target.EndpointUrl}' (status={wfuzzResult.Status}); falling back to ffuf.");
                Logger.Warning(
                    $"ParameterFuzzingTask: wfuzz failed for endpoint='{target.EndpointUrl}' param='{target.ParameterName}'. Falling back to ffuf.",
                    ids);

                ReportProgress(progress, "tool-start",
                    $"Parameter fuzzing fallback: {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}' (ffuf).", ids);

                finalResult = await ffufTool.ExecuteAsync(
                        new ToolRunRequest(ffufTool.Metadata.ToolId, baseInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                        context,
                        cancellationToken)
                    .ConfigureAwait(false);

                evidenceRecord.AddToolRun(finalResult);
                ffufRuns++;
            }

            if (finalResult.IsSuccess)
                successTargetCount++;
            else
                failureTargetCount++;

            var targetFindingCount = 0;
            if (finalResult.ParsedData?.TryGetValue("findingsJson", out var findingsJson) == true &&
                !string.IsNullOrWhiteSpace(findingsJson) &&
                findingsJson != "[]")
            {
                targetFindingCount = TryAppendFindings(findings, findingsJson, target, finalResult.ToolId);
                findingCount += targetFindingCount;
            }

            if (targetFindingCount > 0)
            {
                evidenceRecord.AddFact(
                    $"[fuzz] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': {targetFindingCount} finding candidate(s) via {finalResult.ToolId}.");
            }
            else if (finalResult.IsSuccess)
            {
                evidenceRecord.AddFact(
                    $"[fuzz] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': no high-signal findings via {finalResult.ToolId}.");
            }
            else
            {
                evidenceRecord.AddFact(
                    $"[fuzz] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': tool status={finalResult.Status}.");
            }

            ReportProgress(progress, "tool-complete",
                $"Parameter fuzzing completed for '{target.ParameterName}' with status {finalResult.Status}" +
                (usedFallback ? " (fallback used)." : "."),
                ids);
        }

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("parameter_fuzzing_findings_json", findings.Count > 0 ? JsonSerializer.Serialize(findings) : "[]"),
            ContextPatch.Set("parameter_fuzzing_targets_tested", testedTargetCount.ToString()),
            ContextPatch.Set("parameter_fuzzing_fallback_count", fallbackCount.ToString())
        };

        if (testedTargetCount == 0)
        {
            var noTargetsSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted parameter fuzzing.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "No parameter targets were tested.",
                RecommendedNextTasks: [],
                ContextPatchProposals: contextPatches);

            return BuildFailure("parameter-fuzzing-task", TaskRunStatus.Failed, evidenceRecord, noTargetsSummary, contextPatches, ids, startedAt);
        }

        var finalStatus = successTargetCount == 0
            ? TaskRunStatus.Failed
            : failureTargetCount > 0
                ? TaskRunStatus.Partial
                : TaskRunStatus.Succeeded;

        var summary = new TaskExecutionSummary(
            FinalStatus: finalStatus,
            WhatAttempted: $"Parameter fuzzing against {testedTargetCount} target(s).",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed:
                $"Tested {testedTargetCount} target(s). Successful targets: {successTargetCount}. " +
                $"Failed targets: {failureTargetCount}. Findings: {findingCount}. " +
                $"wfuzz runs: {wfuzzRuns}, ffuf fallback runs: {ffufRuns}.",
            RecommendedNextTasks: [],
            ContextPatchProposals: contextPatches);

        if (finalStatus == TaskRunStatus.Failed)
            return BuildFailure("parameter-fuzzing-task", TaskRunStatus.Failed, evidenceRecord, summary, contextPatches, ids, startedAt);
        if (finalStatus == TaskRunStatus.Partial)
            return BuildFailure("parameter-fuzzing-task", TaskRunStatus.Partial, evidenceRecord, summary, contextPatches, ids, startedAt);

        return BuildSuccess("parameter-fuzzing-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static int TryAppendFindings(
        List<object> target,
        string findingsJson,
        ParameterTarget fuzzTarget,
        string toolId)
    {
        try
        {
            using var doc = JsonDocument.Parse(findingsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return 0;

            var count = 0;
            foreach (var finding in doc.RootElement.EnumerateArray())
            {
                target.Add(new
                {
                    page = fuzzTarget.PageUrl,
                    endpoint = fuzzTarget.EndpointUrl,
                    method = fuzzTarget.HttpMethod,
                    parameter = fuzzTarget.ParameterName,
                    tool = toolId,
                    finding = finding.Clone()
                });
                count++;
            }

            return count;
        }
        catch
        {
            return 0;
        }
    }

    private static List<ParameterTarget> DeserializeTargets(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];
        try
        {
            return JsonSerializer.Deserialize<List<ParameterTarget>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private static int ReadBoundedInt(TaskRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    private static bool TryGetSelectedPagesFilter(
        IReadOnlyDictionary<string, string> inputs,
        out HashSet<string> selectedPages)
    {
        selectedPages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!inputs.TryGetValue(SelectedTestPagesInputKey, out var rawJson) ||
            string.IsNullOrWhiteSpace(rawJson))
            return false;

        try
        {
            var pages = JsonSerializer.Deserialize<List<string>>(rawJson) ?? [];
            foreach (var page in pages)
            {
                var normalized = NormalizePageUrl(page);
                if (!string.IsNullOrWhiteSpace(normalized))
                    selectedPages.Add(normalized);
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsTargetSelected(
        string pageUrl,
        string endpointUrl,
        IReadOnlySet<string> selectedPages)
    {
        var normalizedPage = NormalizePageUrl(pageUrl);
        if (!string.IsNullOrWhiteSpace(normalizedPage) && selectedPages.Contains(normalizedPage))
            return true;

        var normalizedEndpoint = NormalizePageUrl(endpointUrl);
        return !string.IsNullOrWhiteSpace(normalizedEndpoint) &&
               selectedPages.Contains(normalizedEndpoint);
    }

    private static string NormalizePageUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
            return string.Empty;

        var trimmed = rawUrl.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return trimmed;

        var builder = new UriBuilder(uri)
        {
            Query = string.Empty,
            Fragment = string.Empty
        };

        var normalized = builder.Uri.AbsoluteUri.Trim();
        if (normalized.EndsWith("/", StringComparison.Ordinal) && builder.Uri.AbsolutePath != "/")
            normalized = normalized.TrimEnd('/');
        return normalized;
    }

    private sealed record ParameterTarget(
        string PageUrl,
        string EndpointUrl,
        string HttpMethod,
        string ParameterName,
        string ParameterLocation,
        string UrlTemplate,
        string? BodyTemplate);
}
