using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Runs SQL injection testing across parameter targets discovered by ClientSideInvestigatorTask.
/// Uses sqlmap as the execution engine and threads cookies/headers into each run.
/// </summary>
public sealed class SqlInjectionTask : TaskBase
{
    private const string SqlmapToolId = "sqlmap-sql-injection-tool";
    private const string SelectedTestPagesInputKey = "selected_test_pages_json";

    public SqlInjectionTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "sql-injection-task",
        Name: "SQL Injection Task",
        Category: "injection-testing",
        Description: "Tests discovered parameters for SQL injection using sqlmap. " +
                     "Falls back to request-file mode with collected headers.",
        RequiredContextKeys: [],
        SuccessCriteria:
        [
            "At least one parameter target is tested.",
            "SQL injection findings are collected when detected."
        ],
        FailureCriteria:
        [
            "No SQL parameter targets are available from prior investigation.",
            "All sqlmap attempts fail to execute."
        ],
        AllowedToolIds: [SqlmapToolId],
        Impact: ImpactLevel.ActiveLow,
        MaxToolRetries: 0,
        MaxDuration: TimeSpan.FromMinutes(20));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        var targetsJson = context.Get("sql_parameter_targets_json");
        if (string.IsNullOrWhiteSpace(targetsJson) || targetsJson == "[]")
        {
            error = "No SQL parameter targets available in context (sql_parameter_targets_json).";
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

        var tool = GetAllowedTool(SqlmapToolId, ids);
        if (tool is null)
        {
            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted to run SQL injection task.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool '{SqlmapToolId}' is not registered.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("sql-injection-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        var rawTargets = DeserializeTargets(context.Get("sql_parameter_targets_json"));
        var hasSelectedPageFilter = TryGetSelectedPagesFilter(request.Inputs, out var selectedPages);
        if (hasSelectedPageFilter)
        {
            var before = rawTargets.Count;
            rawTargets = rawTargets
                .Where(t => IsTargetSelected(t.PageUrl, t.EndpointUrl, selectedPages))
                .ToList();
            evidenceRecord.AddDecision($"Selected-page filter active: kept {rawTargets.Count}/{before} SQLi target(s).");
        }
        var targets = rawTargets.ToList();

        var headerArtifacts = DeserializeHeaderArtifacts(context.Get("header_artifacts_json"));
        var findings = new List<object>();

        var testedCount = 0;
        var successCount = 0;
        var failureCount = 0;
        var findingCount = 0;

        var cookieHeader = effectiveInputs.TryGetValue("cookies", out var inputCookies) && !string.IsNullOrWhiteSpace(inputCookies)
            ? inputCookies
            : string.Empty;
        var authHeader = effectiveInputs.TryGetValue("authHeader", out var inputAuthHeader) && !string.IsNullOrWhiteSpace(inputAuthHeader)
            ? inputAuthHeader
            : string.Empty;

        evidenceRecord.AddDecision(
            authCookiesUsed || authHeaderUsed
                ? "SQLi inputs enriched with authenticated context."
                : "SQLi running without authenticated context.");

        var securityCookie = TryGetCookieValue(cookieHeader, "security");
        if (!string.IsNullOrWhiteSpace(securityCookie))
        {
            evidenceRecord.AddDecision($"SQLi cookie context: security={securityCookie}.");
            Logger.Info($"SqlInjectionTask: detected cookie security={securityCookie}.", ids);
            if (!securityCookie.Equals("low", StringComparison.OrdinalIgnoreCase))
            {
                evidenceRecord.AddFact(
                    $"[sqli] Security cookie is '{securityCookie}'. SQLi findings may be reduced unless security is set to 'low'.");
            }
        }

        evidenceRecord.AddDecision($"Prepared {targets.Count} SQLi target(s) for testing.");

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

            var headersText = SelectBestHeaders(headerArtifacts, target.EndpointUrl, target.HttpMethod);
            if (!string.IsNullOrWhiteSpace(headersText))
                toolInputs["headersText"] = headersText;

            if (request.Inputs.TryGetValue("sqlmapPath", out var sqlmapPath) && !string.IsNullOrWhiteSpace(sqlmapPath))
                toolInputs["sqlmapPath"] = sqlmapPath;

            if (request.Inputs.TryGetValue("timeoutSeconds", out var timeoutSeconds) && !string.IsNullOrWhiteSpace(timeoutSeconds))
                toolInputs["timeoutSeconds"] = timeoutSeconds;

            if (request.Inputs.TryGetValue("dbms", out var dbms) && !string.IsNullOrWhiteSpace(dbms))
                toolInputs["dbms"] = dbms;

            Logger.Info(
                $"SqlInjectionTask: testing endpoint='{target.EndpointUrl}' method={target.HttpMethod} param='{target.ParameterName}' template='{target.UrlTemplate}'.",
                ids);

            ReportProgress(progress, "tool-start",
                $"SQLi test: {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}'.", ids);

            var toolRequest = new ToolRunRequest(
                tool.Metadata.ToolId,
                toolInputs,
                request.SafetyPolicy,
                ids,
                request.WorkingDirectory);

            var toolResult = await tool.ExecuteAsync(toolRequest, context, cancellationToken).ConfigureAwait(false);
            evidenceRecord.AddToolRun(toolResult);
            testedCount++;

            if (toolResult.IsSuccess)
                successCount++;
            else
                failureCount++;

            var targetFindingCount = 0;
            if (toolResult.ParsedData?.TryGetValue("findingsJson", out var findingsJson) == true &&
                !string.IsNullOrWhiteSpace(findingsJson) &&
                findingsJson != "[]")
            {
                targetFindingCount = TryAppendFindings(findings, findingsJson, target);
                findingCount += targetFindingCount;
            }

            if (targetFindingCount > 0)
            {
                evidenceRecord.AddFact(
                    $"[sqli] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': {targetFindingCount} SQLi signal(s).");
            }
            else if (toolResult.IsSuccess)
            {
                evidenceRecord.AddFact(
                    $"[sqli] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': no SQLi signal detected.");
            }
            else
            {
                evidenceRecord.AddFact(
                    $"[sqli] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': tool status={toolResult.Status}.");
            }

            ReportProgress(progress, "tool-complete",
                $"SQLi test completed for '{target.ParameterName}' with status {toolResult.Status}.", ids);
        }

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("sql_injection_findings_json", findings.Count > 0 ? JsonSerializer.Serialize(findings) : "[]"),
            ContextPatch.Set("sql_injection_targets_tested", testedCount.ToString())
        };

        if (testedCount == 0)
        {
            var noTargetsSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted SQL injection testing.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "No SQL targets were tested.",
                RecommendedNextTasks: [],
                ContextPatchProposals: contextPatches);

            return BuildFailure("sql-injection-task", TaskRunStatus.Failed, evidenceRecord, noTargetsSummary, contextPatches, ids, startedAt);
        }

        var finalStatus = successCount == 0
            ? TaskRunStatus.Failed
            : failureCount > 0
                ? TaskRunStatus.Partial
                : TaskRunStatus.Succeeded;

        var summary = new TaskExecutionSummary(
            FinalStatus: finalStatus,
            WhatAttempted: $"SQL injection testing against {testedCount} parameter target(s).",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed:
                $"Tested {testedCount} target(s). Successful executions: {successCount}. " +
                $"Failed executions: {failureCount}. Findings: {findingCount}.",
            RecommendedNextTasks: [],
            ContextPatchProposals: contextPatches);

        if (finalStatus == TaskRunStatus.Failed)
            return BuildFailure("sql-injection-task", TaskRunStatus.Failed, evidenceRecord, summary, contextPatches, ids, startedAt);
        if (finalStatus == TaskRunStatus.Partial)
            return BuildFailure("sql-injection-task", TaskRunStatus.Partial, evidenceRecord, summary, contextPatches, ids, startedAt);

        return BuildSuccess("sql-injection-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static int TryAppendFindings(List<object> target, string findingsJson, SqlParameterTarget sqlTarget)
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
                    page = sqlTarget.PageUrl,
                    endpoint = sqlTarget.EndpointUrl,
                    method = sqlTarget.HttpMethod,
                    parameter = sqlTarget.ParameterName,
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

    private static List<SqlParameterTarget> DeserializeTargets(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];
        try
        {
            return JsonSerializer.Deserialize<List<SqlParameterTarget>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private static List<HeaderArtifactCapture> DeserializeHeaderArtifacts(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];
        try
        {
            return JsonSerializer.Deserialize<List<HeaderArtifactCapture>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private static string SelectBestHeaders(
        IReadOnlyList<HeaderArtifactCapture> headerArtifacts,
        string endpointUrl,
        string targetMethod)
    {
        if (headerArtifacts.Count == 0 || !Uri.TryCreate(endpointUrl, UriKind.Absolute, out var endpointUri))
            return string.Empty;

        var best = headerArtifacts
            .Select(h => new { Header = h, Score = ScoreHeader(h, endpointUri, targetMethod) })
            .OrderByDescending(x => x.Score)
            .FirstOrDefault();

        return best is null || best.Score < 0
            ? string.Empty
            : best.Header.HeadersText;
    }

    private static int ScoreHeader(HeaderArtifactCapture headerArtifact, Uri endpointUri, string targetMethod)
    {
        if (!Uri.TryCreate(headerArtifact.Url, UriKind.Absolute, out var headerUri))
            return -1;

        if (!string.Equals(headerUri.Scheme, endpointUri.Scheme, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(headerUri.Host, endpointUri.Host, StringComparison.OrdinalIgnoreCase) ||
            headerUri.Port != endpointUri.Port)
        {
            return -1;
        }

        var score = 10;
        if (string.Equals(headerUri.AbsolutePath, endpointUri.AbsolutePath, StringComparison.OrdinalIgnoreCase))
            score += 20;
        if (string.Equals(targetMethod, "GET", StringComparison.OrdinalIgnoreCase))
            score += 2;

        return score;
    }

    private static int ReadBoundedInt(TaskRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    private static string? TryGetCookieValue(string cookieHeader, string cookieName)
    {
        if (string.IsNullOrWhiteSpace(cookieHeader) || string.IsNullOrWhiteSpace(cookieName))
            return null;

        foreach (var segment in cookieHeader.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = segment.Trim();
            var idx = trimmed.IndexOf('=');
            if (idx <= 0)
                continue;

            var name = trimmed[..idx].Trim();
            if (!name.Equals(cookieName, StringComparison.OrdinalIgnoreCase))
                continue;

            return trimmed[(idx + 1)..].Trim();
        }

        return null;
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

    private sealed record SqlParameterTarget(
        string PageUrl,
        string EndpointUrl,
        string HttpMethod,
        string ParameterName,
        string ParameterLocation,
        string UrlTemplate,
        string? BodyTemplate);

    private sealed record HeaderArtifactCapture(
        string Url,
        string HeadersText);
}
