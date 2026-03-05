using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Runs XSS testing across parameter targets discovered by ClientSideInvestigatorTask.
/// Uses dalfox first and falls back to XSStrike when dalfox fails.
/// </summary>
public sealed class XssTask : TaskBase
{
    private const string DalfoxToolId = "dalfox-xss-tool";
    private const string XsstrikeToolId = "xsstrike-xss-tool";
    private const string SelectedTestPagesInputKey = "selected_test_pages_json";

    public XssTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "xss-task",
        Name: "XSS Task",
        Category: "xss-testing",
        Description: "Tests discovered parameters for XSS using dalfox with XSStrike fallback.",
        RequiredContextKeys: [],
        SuccessCriteria:
        [
            "At least one parameter target is tested.",
            "XSS findings are collected when detected."
        ],
        FailureCriteria:
        [
            "No parameter targets are available from prior investigation.",
            "All dalfox/XSStrike attempts fail to execute."
        ],
        AllowedToolIds: [DalfoxToolId, XsstrikeToolId],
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

        var dalfoxTool = GetAllowedTool(DalfoxToolId, ids);
        var xsstrikeTool = GetAllowedTool(XsstrikeToolId, ids);
        if (dalfoxTool is null || xsstrikeTool is null)
        {
            var missing = dalfoxTool is null && xsstrikeTool is null
                ? $"{DalfoxToolId}, {XsstrikeToolId}"
                : dalfoxTool is null
                    ? DalfoxToolId
                    : XsstrikeToolId;

            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted to run XSS task.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool(s) not registered: {missing}.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("xss-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        var rawTargets = DeserializeTargets(context.Get("sql_parameter_targets_json"));
        var hasSelectedPageFilter = TryGetSelectedPagesFilter(request.Inputs, out var selectedPages);
        if (hasSelectedPageFilter)
        {
            var before = rawTargets.Count;
            rawTargets = rawTargets
                .Where(t => IsTargetSelected(t.PageUrl, t.EndpointUrl, selectedPages))
                .ToList();
            evidenceRecord.AddDecision($"Selected-page filter active: kept {rawTargets.Count}/{before} XSS target(s).");
        }
        var targets = rawTargets.ToList();

        var findings = new List<object>();

        var testedCount = 0;
        var successCount = 0;
        var failureCount = 0;
        var findingCount = 0;
        var fallbackCount = 0;
        var dalfoxRuns = 0;
        var xsstrikeRuns = 0;

        var cookieHeader = effectiveInputs.TryGetValue("cookies", out var inputCookies) && !string.IsNullOrWhiteSpace(inputCookies)
            ? inputCookies
            : string.Empty;
        var authHeader = effectiveInputs.TryGetValue("authHeader", out var inputAuthHeader) && !string.IsNullOrWhiteSpace(inputAuthHeader)
            ? inputAuthHeader
            : string.Empty;

        evidenceRecord.AddDecision(
            authCookiesUsed || authHeaderUsed
                ? "XSS inputs enriched with authenticated context."
                : "XSS running without authenticated context.");

        evidenceRecord.AddDecision($"Prepared {targets.Count} XSS target(s) for testing.");

        foreach (var target in targets)
        {
            if (cancellationToken.IsCancellationRequested)
                break;

            var toolInputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["url"] = target.UrlTemplate,
                ["parameterName"] = target.ParameterName,
                ["httpMethod"] = target.HttpMethod
            };

            if (!string.IsNullOrWhiteSpace(target.BodyTemplate))
                toolInputs["bodyTemplate"] = target.BodyTemplate;
            if (!string.IsNullOrWhiteSpace(cookieHeader))
                toolInputs["cookies"] = cookieHeader;
            if (!string.IsNullOrWhiteSpace(authHeader))
                toolInputs["authHeader"] = authHeader;

            if (request.Inputs.TryGetValue("dalfoxPath", out var dalfoxPath) && !string.IsNullOrWhiteSpace(dalfoxPath))
                toolInputs["dalfoxPath"] = dalfoxPath;
            if (request.Inputs.TryGetValue("xsstrikePath", out var xsstrikePath) && !string.IsNullOrWhiteSpace(xsstrikePath))
                toolInputs["xsstrikePath"] = xsstrikePath;
            if (request.Inputs.TryGetValue("timeoutSeconds", out var timeoutSeconds) && !string.IsNullOrWhiteSpace(timeoutSeconds))
                toolInputs["timeoutSeconds"] = timeoutSeconds;
            if (request.Inputs.TryGetValue("blindCallback", out var blindCallback) && !string.IsNullOrWhiteSpace(blindCallback))
                toolInputs["blindCallback"] = blindCallback;

            Logger.Info(
                $"XssTask: testing endpoint='{target.EndpointUrl}' method={target.HttpMethod} param='{target.ParameterName}' template='{target.UrlTemplate}'.",
                ids);

            ReportProgress(progress, "tool-start",
                $"XSS test: {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}' (dalfox).", ids);

            var dalfoxResult = await dalfoxTool.ExecuteAsync(
                new ToolRunRequest(dalfoxTool.Metadata.ToolId, toolInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                context,
                cancellationToken).ConfigureAwait(false);
            evidenceRecord.AddToolRun(dalfoxResult);
            dalfoxRuns++;

            var finalResult = dalfoxResult;
            var usedFallback = false;

            if (!dalfoxResult.IsSuccess)
            {
                usedFallback = true;
                fallbackCount++;
                evidenceRecord.AddDecision(
                    $"dalfox failed for '{target.ParameterName}' on '{target.EndpointUrl}' (status={dalfoxResult.Status}); falling back to XSStrike.");
                Logger.Warning(
                    $"XssTask: dalfox failed for endpoint='{target.EndpointUrl}' param='{target.ParameterName}'. Falling back to XSStrike.",
                    ids);

                ReportProgress(progress, "tool-start",
                    $"XSS fallback: {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}' (xsstrike).", ids);

                finalResult = await xsstrikeTool.ExecuteAsync(
                    new ToolRunRequest(xsstrikeTool.Metadata.ToolId, toolInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                    context,
                    cancellationToken).ConfigureAwait(false);
                evidenceRecord.AddToolRun(finalResult);
                xsstrikeRuns++;
            }

            testedCount++;

            if (finalResult.IsSuccess)
                successCount++;
            else
                failureCount++;

            var targetFindingCount = 0;
            if (finalResult.ParsedData?.TryGetValue("findingsJson", out var findingsJson) == true &&
                !string.IsNullOrWhiteSpace(findingsJson) &&
                findingsJson != "[]")
            {
                targetFindingCount = TryAppendFindings(findings, findingsJson, target);
                findingCount += targetFindingCount;
            }

            if (targetFindingCount > 0)
            {
                evidenceRecord.AddFact(
                    $"[xss] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': {targetFindingCount} XSS finding(s) via {finalResult.ToolId}.");
            }
            else if (finalResult.IsSuccess)
            {
                evidenceRecord.AddFact(
                    $"[xss] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': no XSS findings via {finalResult.ToolId}.");
            }
            else
            {
                evidenceRecord.AddFact(
                    $"[xss] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': tool status={finalResult.Status}.");
            }

            ReportProgress(progress, "tool-complete",
                $"XSS test completed for '{target.ParameterName}' with status {finalResult.Status}" +
                (usedFallback ? " (fallback used)." : "."),
                ids);
        }

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("xss_findings_json", findings.Count > 0 ? JsonSerializer.Serialize(findings) : "[]"),
            ContextPatch.Set("xss_targets_tested", testedCount.ToString()),
            ContextPatch.Set("xss_fallback_count", fallbackCount.ToString())
        };

        if (testedCount == 0)
        {
            var noTargetsSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted XSS testing.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "No XSS targets were tested.",
                RecommendedNextTasks: [],
                ContextPatchProposals: contextPatches);

            return BuildFailure("xss-task", TaskRunStatus.Failed, evidenceRecord, noTargetsSummary, contextPatches, ids, startedAt);
        }

        var finalStatus = successCount == 0
            ? TaskRunStatus.Failed
            : failureCount > 0
                ? TaskRunStatus.Partial
                : TaskRunStatus.Succeeded;

        var summary = new TaskExecutionSummary(
            FinalStatus: finalStatus,
            WhatAttempted: $"XSS testing against {testedCount} parameter target(s).",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed:
                $"Tested {testedCount} target(s). Successful executions: {successCount}. " +
                $"Failed executions: {failureCount}. Findings: {findingCount}. " +
                $"dalfox runs: {dalfoxRuns}, XSStrike fallback runs: {xsstrikeRuns}.",
            RecommendedNextTasks: [],
            ContextPatchProposals: contextPatches);

        if (finalStatus == TaskRunStatus.Failed)
            return BuildFailure("xss-task", TaskRunStatus.Failed, evidenceRecord, summary, contextPatches, ids, startedAt);
        if (finalStatus == TaskRunStatus.Partial)
            return BuildFailure("xss-task", TaskRunStatus.Partial, evidenceRecord, summary, contextPatches, ids, startedAt);

        return BuildSuccess("xss-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static int TryAppendFindings(List<object> target, string findingsJson, ParameterTarget xssTarget)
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
                    page = xssTarget.PageUrl,
                    endpoint = xssTarget.EndpointUrl,
                    method = xssTarget.HttpMethod,
                    parameter = xssTarget.ParameterName,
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
