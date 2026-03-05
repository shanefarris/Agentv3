using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;
using RTFMv2.Core.AI;
using RTFMv2.Core.Models;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Runs file upload vulnerability testing against upload targets discovered by ClientSideInvestigatorTask.
/// Uses curl multipart probes and optional header-enhanced fallback from captured request headers.
/// </summary>
public sealed class FileUploadTask : TaskBase
{
    private const string UploadToolId = "curl-file-upload-tool";
    private const string SelectedTestPagesInputKey = "selected_test_pages_json";
    private const int MaxPolicyHtmlChars = 7000;
    private const int MaxFieldCandidatesPerTarget = 3;
    private static readonly string[] CommonUploadFieldNames =
    [
        "file", "upload", "image", "attachment", "document", "avatar"
    ];

    private readonly IAiManager? _aiManager;
    private readonly AiSettings? _aiSettings;

    public FileUploadTask(AuditLogger logger, ToolRegistry toolRegistry)
        : this(logger, toolRegistry, null, null) { }

    public FileUploadTask(AuditLogger logger, ToolRegistry toolRegistry, IAiManager? aiManager, AiSettings? aiSettings)
        : base(logger, toolRegistry)
    {
        _aiManager = aiManager;
        _aiSettings = aiSettings;
    }

    public override TaskMetadata Metadata => new(
        TaskId: "file-upload-task",
        Name: "File Upload Task",
        Category: "file-upload-testing",
        Description: "Tests discovered upload parameters with curl multipart probes.",
        RequiredContextKeys: [],
        SuccessCriteria:
        [
            "At least one upload target is tested.",
            "Upload findings are collected when detected."
        ],
        FailureCriteria:
        [
            "No upload parameter targets are available from prior investigation.",
            "All upload probe attempts fail to execute."
        ],
        AllowedToolIds: [UploadToolId],
        Impact: ImpactLevel.ActiveLow,
        MaxToolRetries: 0,
        MaxDuration: TimeSpan.FromMinutes(20));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        var targetsJson = context.Get("file_upload_targets_json");
        if (string.IsNullOrWhiteSpace(targetsJson) || targetsJson == "[]")
        {
            error = "No file upload targets available in context (file_upload_targets_json).";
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

        var tool = GetAllowedTool(UploadToolId, ids);
        if (tool is null)
        {
            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted to run file upload task.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool '{UploadToolId}' is not registered.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("file-upload-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        var rawTargets = DeserializeTargets(context.Get("file_upload_targets_json"));
        var hasSelectedPageFilter = TryGetSelectedPagesFilter(request.Inputs, out var selectedPages);
        if (hasSelectedPageFilter)
        {
            var before = rawTargets.Count;
            rawTargets = rawTargets
                .Where(t => IsTargetSelected(t.PageUrl, t.EndpointUrl, selectedPages))
                .ToList();
            evidenceRecord.AddDecision($"Selected-page filter active: kept {rawTargets.Count}/{before} upload target(s).");
        }

        var targets = rawTargets.ToList();

        var headerArtifacts = DeserializeHeaderArtifacts(context.Get("header_artifacts_json"));
        var pageHtml = BuildPageHtmlLookup(DeserializeHtmlCaptures(context.Get("html_artifacts_json")));
        var policyCache = new Dictionary<string, UploadPolicyHint?>(StringComparer.OrdinalIgnoreCase);
        var findings = new List<object>();
        var outcomes = new List<object>();

        var testedCount = 0;
        var successCount = 0;
        var failureCount = 0;
        var findingCount = 0;
        var headerFallbackCount = 0;
        var blockedProbeCount = 0;
        var bypassedCount = 0;
        var unknownPolicyCount = 0;
        var fieldVariantAttemptCount = 0;

        var cookieHeader = effectiveInputs.TryGetValue("cookies", out var inputCookies) && !string.IsNullOrWhiteSpace(inputCookies)
            ? inputCookies
            : string.Empty;
        var authHeader = effectiveInputs.TryGetValue("authHeader", out var inputAuthHeader) && !string.IsNullOrWhiteSpace(inputAuthHeader)
            ? inputAuthHeader
            : string.Empty;

        evidenceRecord.AddDecision(
            authCookiesUsed || authHeaderUsed
                ? "File upload inputs enriched with authenticated context."
                : "File upload testing running without authenticated context.");

        evidenceRecord.AddDecision($"Prepared {targets.Count} upload target(s) for testing.");

        foreach (var target in targets)
        {
            if (cancellationToken.IsCancellationRequested)
                break;

            testedCount++;
            var normalizedEndpoint = NormalizeProbeEndpointUrl(target.EndpointUrl);
            var normalizedTarget = target with { EndpointUrl = normalizedEndpoint };

            var policyHint = await GetUploadPolicyHintAsync(normalizedTarget, pageHtml, policyCache, ids, cancellationToken)
                .ConfigureAwait(false);
            if (policyHint is not null)
            {
                evidenceRecord.AddDecision(
                    $"Upload policy hint for {normalizedTarget.PageUrl}: allowed=[{string.Join(",", policyHint.AllowedExtensions)}], blocked=[{string.Join(",", policyHint.BlockedExtensions)}], confidence={policyHint.Confidence}.");
            }

            var fieldCandidates = BuildRankedFieldCandidates(normalizedTarget, MaxFieldCandidatesPerTarget);
            if (fieldCandidates.Count > 1)
            {
                evidenceRecord.AddDecision(
                    $"Upload field uncertainty for '{normalizedTarget.EndpointUrl}': trying {fieldCandidates.Count} candidate parameter(s): {string.Join(", ", fieldCandidates)}.");
            }

            var targetRuns = new List<ToolRunResult>();
            var targetFindingCount = 0;
            var targetSucceeded = false;
            var finalClassification = new UploadClassification("Unknown", "No conclusive upload response detected.");
            var finalParameter = normalizedTarget.FileParameterName;
            ToolRunResult? finalBlockedRun = null;

            for (var i = 0; i < fieldCandidates.Count; i++)
            {
                var fieldParameter = fieldCandidates[i];
                var candidateTarget = normalizedTarget with { FileParameterName = fieldParameter };
                fieldVariantAttemptCount++;

                var baseInputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["url"] = candidateTarget.EndpointUrl,
                    ["fileParameterName"] = candidateTarget.FileParameterName,
                    ["httpMethod"] = candidateTarget.HttpMethod
                };

                if (!string.IsNullOrWhiteSpace(candidateTarget.BodyTemplate))
                    baseInputs["bodyTemplate"] = candidateTarget.BodyTemplate;
                if (!string.IsNullOrWhiteSpace(cookieHeader))
                    baseInputs["cookies"] = cookieHeader;
                if (!string.IsNullOrWhiteSpace(authHeader))
                    baseInputs["authHeader"] = authHeader;

                var headersText = SelectBestHeaders(headerArtifacts, candidateTarget.EndpointUrl, candidateTarget.HttpMethod);
                if (!string.IsNullOrWhiteSpace(headersText))
                    baseInputs["headersText"] = headersText;

                if (request.Inputs.TryGetValue("curlPath", out var curlPath) && !string.IsNullOrWhiteSpace(curlPath))
                    baseInputs["curlPath"] = curlPath;
                if (request.Inputs.TryGetValue("timeoutSeconds", out var timeoutSeconds) && !string.IsNullOrWhiteSpace(timeoutSeconds))
                    baseInputs["timeoutSeconds"] = timeoutSeconds;
                if (request.Inputs.TryGetValue("uploadTestPayload", out var testPayload) && !string.IsNullOrWhiteSpace(testPayload))
                    baseInputs["uploadTestPayload"] = testPayload;
                if (request.Inputs.TryGetValue("uploadContentType", out var uploadContentType) && !string.IsNullOrWhiteSpace(uploadContentType))
                    baseInputs["uploadContentType"] = uploadContentType;

                var baselineInputs = new Dictionary<string, string>(baseInputs, StringComparer.OrdinalIgnoreCase)
                {
                    ["probeLabel"] = $"baseline-allowed:{fieldParameter}"
                };

                if (request.Inputs.TryGetValue("uploadTestFilename", out var userFilename) && !string.IsNullOrWhiteSpace(userFilename))
                {
                    baselineInputs["uploadTestFilename"] = userFilename;
                }
                else if (policyHint is not null && policyHint.AllowedExtensions.Count > 0)
                {
                    baselineInputs["uploadTestFilename"] = $"rtfm-upload-allowed.{policyHint.AllowedExtensions[0]}";
                }

                if (policyHint is not null &&
                    policyHint.AllowedMimeTypes.Count > 0 &&
                    !baselineInputs.ContainsKey("uploadContentType"))
                {
                    baselineInputs["uploadContentType"] = policyHint.AllowedMimeTypes[0];
                }

                var baselineRun = await ExecuteUploadProbeAsync(
                    tool, candidateTarget, baselineInputs, "baseline", request, context, evidenceRecord, ids, progress, cancellationToken)
                    .ConfigureAwait(false);
                targetRuns.Add(baselineRun);

                if (baselineRun.ParsedData?.TryGetValue("headerFallbackUsed", out var baselineFallbackRaw) == true &&
                    baselineFallbackRaw.Equals("true", StringComparison.OrdinalIgnoreCase))
                {
                    headerFallbackCount++;
                }

                var candidateFindingCount = 0;
                if (baselineRun.ParsedData?.TryGetValue("findingsJson", out var baselineFindingsJson) == true &&
                    !string.IsNullOrWhiteSpace(baselineFindingsJson) &&
                    baselineFindingsJson != "[]")
                {
                    var appended = TryAppendFindings(findings, baselineFindingsJson, candidateTarget);
                    candidateFindingCount += appended;
                    targetFindingCount += appended;
                    findingCount += appended;
                }

                ToolRunResult? blockedRun = null;
                if (policyHint is not null && policyHint.BlockedExtensions.Count > 0)
                {
                    blockedProbeCount++;
                    var blockedInputs = new Dictionary<string, string>(baseInputs, StringComparer.OrdinalIgnoreCase)
                    {
                        ["probeLabel"] = $"blocked-policy-probe:{fieldParameter}",
                        ["uploadTestFilename"] = $"rtfm-upload-blocked.{policyHint.BlockedExtensions[0]}"
                    };

                    if (!request.Inputs.ContainsKey("uploadContentType"))
                    {
                        blockedInputs["uploadContentType"] = policyHint.BlockedMimeTypes.Count > 0
                            ? policyHint.BlockedMimeTypes[0]
                            : "application/x-php";
                    }

                    blockedRun = await ExecuteUploadProbeAsync(
                        tool, candidateTarget, blockedInputs, "blocked-policy", request, context, evidenceRecord, ids, progress, cancellationToken)
                        .ConfigureAwait(false);
                    targetRuns.Add(blockedRun);

                    if (blockedRun.ParsedData?.TryGetValue("headerFallbackUsed", out var blockedFallbackRaw) == true &&
                        blockedFallbackRaw.Equals("true", StringComparison.OrdinalIgnoreCase))
                    {
                        headerFallbackCount++;
                    }

                    if (blockedRun.ParsedData?.TryGetValue("findingsJson", out var blockedFindingsJson) == true &&
                        !string.IsNullOrWhiteSpace(blockedFindingsJson) &&
                        blockedFindingsJson != "[]")
                    {
                        var appended = TryAppendFindings(findings, blockedFindingsJson, candidateTarget);
                        candidateFindingCount += appended;
                        targetFindingCount += appended;
                        findingCount += appended;
                    }
                }

                Logger.Info(
                    $"FileUploadTask: testing endpoint='{candidateTarget.EndpointUrl}' method={candidateTarget.HttpMethod} fileParam='{candidateTarget.FileParameterName}'.",
                    ids);

                var candidateSucceeded = baselineRun.Status is ToolRunStatus.Success or ToolRunStatus.Partial ||
                                         (blockedRun is not null && blockedRun.Status is ToolRunStatus.Success or ToolRunStatus.Partial);
                targetSucceeded = targetSucceeded || candidateSucceeded;

                var classification = ClassifyUploadOutcome(policyHint, baselineRun, blockedRun);
                outcomes.Add(new
                {
                    page = candidateTarget.PageUrl,
                    endpoint = candidateTarget.EndpointUrl,
                    method = candidateTarget.HttpMethod,
                    parameter = candidateTarget.FileParameterName,
                    sourceParameter = normalizedTarget.FileParameterName,
                    parameterConfidence = normalizedTarget.FieldNameConfidence,
                    parameterInferred = normalizedTarget.FieldNameInferred,
                    classification = classification.Outcome,
                    rationale = classification.Rationale,
                    policyConfidence = policyHint?.Confidence ?? "none",
                    blockedProbeAttempted = blockedRun is not null
                });

                finalClassification = classification;
                finalParameter = fieldParameter;
                finalBlockedRun = blockedRun;

                var shouldTryAnother =
                    i < fieldCandidates.Count - 1 &&
                    IsFieldUncertain(normalizedTarget) &&
                    candidateFindingCount == 0 &&
                    classification.Outcome.Equals("Unknown", StringComparison.OrdinalIgnoreCase);

                if (shouldTryAnother)
                {
                    evidenceRecord.AddDecision(
                        $"Upload probe inconclusive for '{candidateTarget.EndpointUrl}' using field '{fieldParameter}' — trying next candidate.");
                    continue;
                }

                break;
            }

            if (targetSucceeded)
                successCount++;
            else
                failureCount++;

            if (finalClassification.Outcome.Equals("Bypassed", StringComparison.OrdinalIgnoreCase))
            {
                bypassedCount++;
                findings.Add(new
                {
                    EndpointUrl = normalizedTarget.EndpointUrl,
                    HttpMethod = normalizedTarget.HttpMethod,
                    FileParameterName = finalParameter,
                    HttpStatusCode = 0,
                    Indicator = "policy-bypass",
                    UploadedFileName = finalBlockedRun?.ParsedData?.GetValueOrDefault("uploadedFileName", string.Empty) ?? string.Empty,
                    EvidenceUrl = string.Empty,
                    Notes = finalClassification.Rationale,
                    ResponseSnippet = string.Empty
                });
                findingCount++;
            }

            if (finalClassification.Outcome.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                unknownPolicyCount++;

            if (targetFindingCount > 0)
            {
                evidenceRecord.AddFact(
                    $"[upload] {normalizedTarget.EndpointUrl} [{normalizedTarget.HttpMethod}] file param '{finalParameter}': {targetFindingCount} finding signal(s), outcome={finalClassification.Outcome}.");
            }
            else if (targetSucceeded)
            {
                evidenceRecord.AddFact(
                    $"[upload] {normalizedTarget.EndpointUrl} [{normalizedTarget.HttpMethod}] file param '{finalParameter}': no upload findings, outcome={finalClassification.Outcome}.");
            }
            else
            {
                evidenceRecord.AddFact(
                    $"[upload] {normalizedTarget.EndpointUrl} [{normalizedTarget.HttpMethod}] file param '{finalParameter}': tool execution failed, outcome={finalClassification.Outcome}.");
            }
        }

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("file_upload_findings_json", findings.Count > 0 ? JsonSerializer.Serialize(findings) : "[]"),
            ContextPatch.Set("file_upload_targets_tested", testedCount.ToString()),
            ContextPatch.Set("file_upload_header_fallback_count", headerFallbackCount.ToString()),
            ContextPatch.Set("file_upload_field_variant_attempts", fieldVariantAttemptCount.ToString()),
            ContextPatch.Set("file_upload_outcomes_json", outcomes.Count > 0 ? JsonSerializer.Serialize(outcomes) : "[]")
        };

        if (testedCount == 0)
        {
            var noTargetsSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted file upload testing.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "No upload targets were tested.",
                RecommendedNextTasks: [],
                ContextPatchProposals: contextPatches);

            return BuildFailure("file-upload-task", TaskRunStatus.Failed, evidenceRecord, noTargetsSummary, contextPatches, ids, startedAt);
        }

        var finalStatus = successCount == 0
            ? TaskRunStatus.Failed
            : failureCount > 0
                ? TaskRunStatus.Partial
                : TaskRunStatus.Succeeded;

        var summary = new TaskExecutionSummary(
            FinalStatus: finalStatus,
            WhatAttempted: $"File upload testing against {testedCount} upload target(s).",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed:
                $"Tested {testedCount} target(s). Successful executions: {successCount}. " +
                $"Failed executions: {failureCount}. Findings: {findingCount}. " +
                $"Field variants attempted: {fieldVariantAttemptCount}. " +
                $"Header fallback used: {headerFallbackCount}. " +
                $"Blocked-policy probes: {blockedProbeCount}. Bypassed: {bypassedCount}. Unknown-policy: {unknownPolicyCount}.",
            RecommendedNextTasks: [],
            ContextPatchProposals: contextPatches);

        if (finalStatus == TaskRunStatus.Failed)
            return BuildFailure("file-upload-task", TaskRunStatus.Failed, evidenceRecord, summary, contextPatches, ids, startedAt);
        if (finalStatus == TaskRunStatus.Partial)
            return BuildFailure("file-upload-task", TaskRunStatus.Partial, evidenceRecord, summary, contextPatches, ids, startedAt);

        return BuildSuccess("file-upload-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static int TryAppendFindings(List<object> target, string findingsJson, FileUploadTarget uploadTarget)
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
                    page = uploadTarget.PageUrl,
                    endpoint = uploadTarget.EndpointUrl,
                    method = uploadTarget.HttpMethod,
                    parameter = uploadTarget.FileParameterName,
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

    private async Task<ToolRunResult> ExecuteUploadProbeAsync(
        RTFMv2.Agents.Abstractions.ITool tool,
        FileUploadTarget target,
        IReadOnlyDictionary<string, string> toolInputs,
        string probeLabel,
        TaskRunRequest request,
        AgentContext context,
        TaskEvidenceRecord evidenceRecord,
        CorrelationIds ids,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken)
    {
        ReportProgress(progress, "tool-start",
            $"Upload {probeLabel}: {target.EndpointUrl} [{target.HttpMethod}] param '{target.FileParameterName}'.", ids);

        var toolRequest = new ToolRunRequest(
            tool.Metadata.ToolId,
            toolInputs,
            request.SafetyPolicy,
            ids,
            request.WorkingDirectory);

        var result = await tool.ExecuteAsync(toolRequest, context, cancellationToken).ConfigureAwait(false);
        evidenceRecord.AddToolRun(result);

        ReportProgress(progress, "tool-complete",
            $"Upload {probeLabel} completed for '{target.FileParameterName}' with status {result.Status}.", ids);

        return result;
    }

    private async Task<UploadPolicyHint?> GetUploadPolicyHintAsync(
        FileUploadTarget target,
        IReadOnlyDictionary<string, string> pageHtml,
        IDictionary<string, UploadPolicyHint?> cache,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
            return null;
        if (_aiManager is null || _aiSettings is null || !_aiSettings.IsEnabled)
            return null;

        var pageKey = NormalizePageUrl(target.PageUrl);
        if (string.IsNullOrWhiteSpace(pageKey))
            pageKey = NormalizePageUrl(target.EndpointUrl);
        if (string.IsNullOrWhiteSpace(pageKey))
            return null;

        if (cache.TryGetValue(pageKey, out var cached))
            return cached;

        if (!pageHtml.TryGetValue(pageKey, out var html) || string.IsNullOrWhiteSpace(html))
        {
            cache[pageKey] = null;
            return null;
        }

        var trimmedHtml = html.Length > MaxPolicyHtmlChars ? html[..MaxPolicyHtmlChars] : html;
        var prompt =
            "You are a web app security analyst. Infer file upload allow/deny policy from this page HTML. " +
            "Use explicit text, labels, validation hints, accept attributes, and error/help messages. " +
            "Return ONLY valid JSON:\n" +
            "{\n" +
            "  \"allowedExtensions\": [\"jpg\",\"png\"],\n" +
            "  \"blockedExtensions\": [\"php\",\"aspx\"],\n" +
            "  \"allowedMimeTypes\": [\"image/jpeg\"],\n" +
            "  \"blockedMimeTypes\": [\"application/x-php\"],\n" +
            "  \"confidence\": \"low|medium|high\",\n" +
            "  \"summary\": \"short summary\",\n" +
            "  \"evidence\": [\"line or phrase\"]\n" +
            "}\n" +
            "If unknown, use empty arrays and confidence=\"low\".\n\n" +
            $"URL: {target.PageUrl}\n\nHTML:\n{trimmedHtml}";

        try
        {
            var responses = await _aiManager.QuickPromptAsync(prompt, _aiSettings).ConfigureAwait(false);
            var rawResponse = responses.Values.FirstOrDefault() ?? string.Empty;
            var hint = ParseUploadPolicyHint(rawResponse);
            cache[pageKey] = hint;
            if (hint is not null)
            {
                Logger.Info(
                    $"FileUploadTask: inferred policy for '{pageKey}' allowed={hint.AllowedExtensions.Count}, blocked={hint.BlockedExtensions.Count}, confidence={hint.Confidence}.",
                    ids);
            }
            return hint;
        }
        catch (Exception ex)
        {
            Logger.Warning($"FileUploadTask: upload policy inference failed for '{pageKey}': {ex.Message}", ids);
            cache[pageKey] = null;
            return null;
        }
    }

    private static UploadPolicyHint? ParseUploadPolicyHint(string rawResponse)
    {
        if (string.IsNullOrWhiteSpace(rawResponse))
            return null;

        var start = rawResponse.IndexOf('{');
        var end = rawResponse.LastIndexOf('}');
        if (start < 0 || end <= start)
            return null;

        var json = rawResponse[start..(end + 1)];
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            var allowedExtensions = ReadStringArray(root, "allowedExtensions")
                .Select(NormalizeExtension)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var blockedExtensions = ReadStringArray(root, "blockedExtensions")
                .Select(NormalizeExtension)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var allowedMimeTypes = ReadStringArray(root, "allowedMimeTypes")
                .Select(v => v.Trim())
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var blockedMimeTypes = ReadStringArray(root, "blockedMimeTypes")
                .Select(v => v.Trim())
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var confidence = root.TryGetProperty("confidence", out var confidenceEl)
                ? (confidenceEl.GetString() ?? "low").Trim().ToLowerInvariant()
                : "low";
            if (confidence is not ("low" or "medium" or "high"))
                confidence = "low";

            var summary = root.TryGetProperty("summary", out var summaryEl)
                ? summaryEl.GetString() ?? string.Empty
                : string.Empty;
            var evidence = ReadStringArray(root, "evidence")
                .Select(v => v.Trim())
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .ToList();

            return new UploadPolicyHint(
                AllowedExtensions: allowedExtensions,
                BlockedExtensions: blockedExtensions,
                AllowedMimeTypes: allowedMimeTypes,
                BlockedMimeTypes: blockedMimeTypes,
                Confidence: confidence,
                Summary: summary,
                Evidence: evidence);
        }
        catch
        {
            return null;
        }
    }

    private static List<string> ReadStringArray(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out var value) || value.ValueKind != JsonValueKind.Array)
            return [];

        var results = new List<string>();
        foreach (var element in value.EnumerateArray())
        {
            if (element.ValueKind == JsonValueKind.String)
            {
                var text = element.GetString();
                if (!string.IsNullOrWhiteSpace(text))
                    results.Add(text);
            }
            else
            {
                var text = element.ToString();
                if (!string.IsNullOrWhiteSpace(text))
                    results.Add(text);
            }
        }

        return results;
    }

    private static string NormalizeExtension(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        var normalized = raw.Trim().Trim().TrimStart('.').ToLowerInvariant();
        if (normalized.Contains('/', StringComparison.Ordinal))
            return string.Empty;
        if (normalized.Contains('*', StringComparison.Ordinal))
            return string.Empty;

        return normalized;
    }

    private static UploadClassification ClassifyUploadOutcome(
        UploadPolicyHint? policyHint,
        ToolRunResult baselineRun,
        ToolRunResult? blockedRun)
    {
        var baselineAccepted = IsTruthy(baselineRun.ParsedData?.GetValueOrDefault("uploadAccepted"));
        var baselineRejected = IsTruthy(baselineRun.ParsedData?.GetValueOrDefault("uploadRejected"));

        var blockedAccepted = blockedRun is not null &&
                              IsTruthy(blockedRun.ParsedData?.GetValueOrDefault("uploadAccepted"));
        var blockedRejected = blockedRun is not null &&
                              IsTruthy(blockedRun.ParsedData?.GetValueOrDefault("uploadRejected"));

        if (blockedRun is not null)
        {
            if (blockedAccepted)
            {
                return new UploadClassification(
                    "Bypassed",
                    "Blocked-policy probe appeared accepted by the server.");
            }

            if (blockedRejected && baselineAccepted)
            {
                return new UploadClassification(
                    "Blocked",
                    "Blocked-policy probe was rejected while baseline probe was accepted.");
            }

            if (blockedRejected && !baselineAccepted)
            {
                return new UploadClassification(
                    "Blocked",
                    "Blocked-policy probe was rejected by server-side validation.");
            }

            if (baselineAccepted)
            {
                return new UploadClassification(
                    "Allowed",
                    "Baseline probe accepted; blocked-policy probe inconclusive.");
            }
        }

        if (baselineAccepted)
        {
            return new UploadClassification(
                policyHint is null ? "Allowed" : "Allowed",
                "Baseline probe appeared accepted by the server.");
        }

        if (baselineRejected)
        {
            return new UploadClassification(
                "Blocked",
                "Baseline probe appeared rejected by the server.");
        }

        return new UploadClassification(
            "Unknown",
            "Could not determine policy outcome from probe responses.");
    }

    private static bool IsTruthy(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;

        return value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("1", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("yes", StringComparison.OrdinalIgnoreCase);
    }

    private static IReadOnlyDictionary<string, string> BuildPageHtmlLookup(IReadOnlyList<HtmlCapture> captures)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var capture in captures)
        {
            var key = NormalizePageUrl(capture.Url);
            if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(capture.Html))
                continue;

            if (!map.TryGetValue(key, out var existing) || capture.Html.Length > existing.Length)
                map[key] = capture.Html;
        }

        return map;
    }

    private static List<HtmlCapture> DeserializeHtmlCaptures(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];
        try
        {
            return JsonSerializer.Deserialize<List<HtmlCapture>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private static List<FileUploadTarget> DeserializeTargets(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];
        try
        {
            return JsonSerializer.Deserialize<List<FileUploadTarget>>(json) ?? [];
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
        if (string.Equals(targetMethod, "POST", StringComparison.OrdinalIgnoreCase))
            score += 2;

        return score;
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

    private static string NormalizeProbeEndpointUrl(string endpointUrl)
    {
        if (string.IsNullOrWhiteSpace(endpointUrl))
            return endpointUrl;
        if (!Uri.TryCreate(endpointUrl, UriKind.Absolute, out var uri))
            return endpointUrl.Trim();
        if (string.IsNullOrEmpty(uri.Fragment))
            return uri.AbsoluteUri;
        return new UriBuilder(uri) { Fragment = string.Empty }.Uri.AbsoluteUri;
    }

    private static bool IsFieldUncertain(FileUploadTarget target)
    {
        if (!string.Equals(target.FieldNameConfidence, "high", StringComparison.OrdinalIgnoreCase))
            return true;
        return target.FieldNameInferred;
    }

    private static List<string> BuildRankedFieldCandidates(FileUploadTarget target, int maxCandidates)
    {
        var candidates = new List<string>();

        void Add(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return;
            if (candidates.Contains(value.Trim(), StringComparer.OrdinalIgnoreCase))
                return;
            candidates.Add(value.Trim());
        }

        Add(target.FileParameterName);
        if (target.CandidateFieldNames is not null)
        {
            foreach (var candidate in target.CandidateFieldNames)
                Add(candidate);
        }

        if (IsFieldUncertain(target))
        {
            foreach (var common in CommonUploadFieldNames)
                Add(common);
        }

        if (candidates.Count == 0)
            candidates.Add("file");

        var limit = IsFieldUncertain(target) ? Math.Max(1, maxCandidates) : 1;
        return candidates.Take(limit).ToList();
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

    private sealed record FileUploadTarget(
        string PageUrl,
        string EndpointUrl,
        string HttpMethod,
        string FileParameterName,
        string? BodyTemplate,
        bool FieldNameInferred = false,
        string FieldNameConfidence = "high",
        List<string>? CandidateFieldNames = null);

    private sealed record HeaderArtifactCapture(
        string Url,
        string HeadersText);

    private sealed record HtmlCapture(
        string Url,
        string Html);

    private sealed record UploadPolicyHint(
        List<string> AllowedExtensions,
        List<string> BlockedExtensions,
        List<string> AllowedMimeTypes,
        List<string> BlockedMimeTypes,
        string Confidence,
        string Summary,
        List<string> Evidence);

    private sealed record UploadClassification(
        string Outcome,
        string Rationale);
}
