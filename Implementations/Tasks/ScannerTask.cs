using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Runs scanner tools against the target URL:
/// 1) Nuclei scanner tool
/// 2) ZAP API scanner tool (only when zapUrl + zapApiKey are provided)
/// </summary>
public sealed class ScannerTask : TaskBase
{
    private const string NucleiToolId = "nuclei-scanner-tool";
    private const string ZapToolId = "zap-api-scanner-tool";

    public ScannerTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "scanner-task",
        Name: "Scanner Task",
        Category: "vulnerability-scanning",
        Description: "Runs nuclei and optional ZAP API scan against the target URL.",
        RequiredContextKeys: ["url"],
        SuccessCriteria:
        [
            "At least one scanner tool executes successfully.",
            "Findings are captured when detected."
        ],
        FailureCriteria:
        [
            "No scanner tool could execute.",
            "All executed scanner tools failed."
        ],
        AllowedToolIds: [NucleiToolId, ZapToolId],
        Impact: ImpactLevel.ActiveLow,
        MaxToolRetries: 0,
        MaxDuration: TimeSpan.FromMinutes(30));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        if (!TryGetInput(request, "url", out var url))
        {
            error = "Required input 'url' is missing.";
            return false;
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out _))
        {
            error = $"Input 'url' is not a valid absolute URL: {url}";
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
        var targetUrl = effectiveInputs.GetValueOrDefault("url", string.Empty);

        evidenceRecord.AddFact(
            $"[scanner][auth] cookies_used={authCookiesUsed} auth_header_used={authHeaderUsed}");
        evidenceRecord.AddDecision(
            authCookiesUsed || authHeaderUsed
                ? "Scanner inputs enriched with authenticated context."
                : "Scanner running without authenticated context.");

        var nucleiTool = GetAllowedTool(NucleiToolId, ids);
        var zapTool = GetAllowedTool(ZapToolId, ids);

        if (nucleiTool is null && zapTool is null)
        {
            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted scanner task.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool(s) not registered: {NucleiToolId}, {ZapToolId}.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("scanner-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        var executedRuns = new List<ToolRunResult>();

        // Nuclei (always attempted when tool is available)
        if (nucleiTool is not null)
        {
            evidenceRecord.AddDecision($"Selected tool: {NucleiToolId}");
            ReportProgress(progress, "tool-start", $"Executing '{nucleiTool.Metadata.Name}'.", ids);

            var nucleiResult = await nucleiTool.ExecuteAsync(
                new ToolRunRequest(NucleiToolId, effectiveInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                context,
                cancellationToken).ConfigureAwait(false);

            evidenceRecord.AddToolRun(nucleiResult);
            executedRuns.Add(nucleiResult);

            var nucleiRunFindingCount = ParseNonNegativeInt(nucleiResult.ParsedData?.GetValueOrDefault("findingCount"));
            evidenceRecord.AddFact(
                $"[scanner][nuclei] status={nucleiResult.Status} findings={nucleiRunFindingCount} target={targetUrl}");

            ReportProgress(progress, "tool-complete",
                $"Tool '{nucleiTool.Metadata.Name}' completed: {nucleiResult.Status}.", ids);
        }
        else
        {
            evidenceRecord.AddDecision($"Tool '{NucleiToolId}' not available — skipping.");
        }

        // ZAP API (attempted only when zap input fields are provided)
        var hasZapUrl = effectiveInputs.TryGetValue("zapUrl", out var zapUrl) && !string.IsNullOrWhiteSpace(zapUrl);
        var hasZapApiKey = effectiveInputs.TryGetValue("zapApiKey", out var zapApiKey) && !string.IsNullOrWhiteSpace(zapApiKey);
        if (zapTool is null)
        {
            evidenceRecord.AddDecision($"Tool '{ZapToolId}' not available — skipping.");
        }
        else if (!hasZapUrl || !hasZapApiKey)
        {
            evidenceRecord.AddDecision("ZAP scan skipped: missing zapUrl or zapApiKey input.");
            evidenceRecord.AddFact("[scanner][zap] skipped: missing zapUrl or zapApiKey.");
        }
        else
        {
            evidenceRecord.AddDecision($"Selected tool: {ZapToolId}");
            ReportProgress(progress, "tool-start", $"Executing '{zapTool.Metadata.Name}'.", ids);

            var zapResult = await zapTool.ExecuteAsync(
                new ToolRunRequest(ZapToolId, effectiveInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                context,
                cancellationToken).ConfigureAwait(false);

            evidenceRecord.AddToolRun(zapResult);
            executedRuns.Add(zapResult);

            var zapRunFindingCount = ParseNonNegativeInt(zapResult.ParsedData?.GetValueOrDefault("findingCount"));
            evidenceRecord.AddFact(
                $"[scanner][zap] status={zapResult.Status} findings={zapRunFindingCount} target={targetUrl} zap={zapUrl}");

            ReportProgress(progress, "tool-complete",
                $"Tool '{zapTool.Metadata.Name}' completed: {zapResult.Status}.", ids);
        }

        var executedCount = executedRuns.Count;
        var successCount = executedRuns.Count(r => r.IsSuccess);
        var failureCount = executedRuns.Count(r => !r.IsSuccess);

        var nucleiRun = executedRuns.FirstOrDefault(r => r.ToolId.Equals(NucleiToolId, StringComparison.OrdinalIgnoreCase));
        var zapRun = executedRuns.FirstOrDefault(r => r.ToolId.Equals(ZapToolId, StringComparison.OrdinalIgnoreCase));

        var nucleiFindingsJson = nucleiRun?.ParsedData?.GetValueOrDefault("findingsJson") ?? "[]";
        var zapFindingsJson = zapRun?.ParsedData?.GetValueOrDefault("findingsJson") ?? "[]";
        var nucleiFindingCount = ParseNonNegativeInt(nucleiRun?.ParsedData?.GetValueOrDefault("findingCount"));
        var zapFindingCount = ParseNonNegativeInt(zapRun?.ParsedData?.GetValueOrDefault("findingCount"));
        var totalFindings = nucleiFindingCount + zapFindingCount;

        var combinedScannerJson = JsonSerializer.Serialize(new
        {
            TargetUrl = targetUrl,
            Nuclei = new { Findings = JsonSafeParseArray(nucleiFindingsJson), Count = nucleiFindingCount },
            Zap = new { Findings = JsonSafeParseArray(zapFindingsJson), Count = zapFindingCount }
        });

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("scanner_nuclei_findings_json", nucleiFindingsJson),
            ContextPatch.Set("scanner_zap_findings_json", zapFindingsJson),
            ContextPatch.Set("scanner_findings_json", combinedScannerJson),
            ContextPatch.Set("scanner_total_findings", totalFindings.ToString()),
            ContextPatch.Set("scanner_targets_tested", targetUrl)
        };

        if (executedCount == 0)
        {
            var noToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: $"Scanner task for '{targetUrl}'.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "No scanner tool was executed (tools unavailable or ZAP inputs missing).",
                RecommendedNextTasks: [],
                ContextPatchProposals: contextPatches);

            return BuildFailure("scanner-task", TaskRunStatus.Failed, evidenceRecord, noToolSummary, contextPatches, ids, startedAt);
        }

        var finalStatus = successCount == 0
            ? TaskRunStatus.Failed
            : failureCount > 0
                ? TaskRunStatus.Partial
                : TaskRunStatus.Succeeded;

        var summary = new TaskExecutionSummary(
            FinalStatus: finalStatus,
            WhatAttempted: $"Scanner task for '{targetUrl}' using nuclei and optional ZAP API scan.",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed:
                $"Executed scanners: {executedCount}. Successful: {successCount}. Failed: {failureCount}. " +
                $"Findings: nuclei={nucleiFindingCount}, zap={zapFindingCount}, total={totalFindings}.",
            RecommendedNextTasks: [],
            ContextPatchProposals: contextPatches);

        if (finalStatus == TaskRunStatus.Failed)
            return BuildFailure("scanner-task", TaskRunStatus.Failed, evidenceRecord, summary, contextPatches, ids, startedAt);
        if (finalStatus == TaskRunStatus.Partial)
            return BuildFailure("scanner-task", TaskRunStatus.Partial, evidenceRecord, summary, contextPatches, ids, startedAt);

        return BuildSuccess("scanner-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static int ParseNonNegativeInt(string? raw)
    {
        if (!int.TryParse(raw, out var value))
            return 0;
        return Math.Max(0, value);
    }

    private static object[] JsonSafeParseArray(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return [];

            return doc.RootElement
                .EnumerateArray()
                .Select(el => JsonSerializer.Deserialize<object>(el.GetRawText())!)
                .Where(o => o is not null)
                .ToArray();
        }
        catch
        {
            return [];
        }
    }
}
