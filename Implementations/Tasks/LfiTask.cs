using System.Text.Json;
using System.IO;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Runs Local File Inclusion (LFI) testing over discovered parameter targets.
/// Uses OS-aware payload set selection (linux/windows) inferred from detected_os context.
/// </summary>
public sealed class LfiTask : TaskBase
{
    private const string LfiToolId = "http-lfi-probe-tool";
    private const string SelectedTestPagesInputKey = "selected_test_pages_json";
    private const string CapturedRequestsJsonlInputKey = "captured_requests_jsonl";

    public LfiTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "lfi-task",
        Name: "LFI Task",
        Category: "lfi-testing",
        Description: "Tests discovered parameters for Local File Inclusion using OS-specific payload lists.",
        RequiredContextKeys: [],
        SuccessCriteria:
        [
            "At least one parameter target is tested.",
            "LFI findings are collected when signatures are detected."
        ],
        FailureCriteria:
        [
            "No parameter targets are available from prior investigation.",
            "All LFI probe attempts fail to execute."
        ],
        AllowedToolIds: [LfiToolId],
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
        var hasContextAuthHeader = AuthContextInputBuilder.TryGetAuthHeaderFromContext(context, out var contextAuthHeader);

        var tool = GetAllowedTool(LfiToolId, ids);
        if (tool is null)
        {
            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted to run LFI testing task.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool '{LfiToolId}' is not registered.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("lfi-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        var rawTargets = DeserializeTargets(context.Get("sql_parameter_targets_json"));
        var hasSelectedPageFilter = TryGetSelectedPagesFilter(request.Inputs, out var selectedPages);
        if (hasSelectedPageFilter)
        {
            var before = rawTargets.Count;
            rawTargets = rawTargets
                .Where(t => IsTargetSelected(t.PageUrl, t.EndpointUrl, selectedPages))
                .ToList();
            evidenceRecord.AddDecision($"Selected-page filter active: kept {rawTargets.Count}/{before} LFI target(s).");
        }

        var targets = rawTargets.ToList();

        var capturedRequestCookies = TryResolveCaptureJsonlPath(request.Inputs, out var captureJsonlPath)
            ? LoadCapturedRequestCookies(captureJsonlPath!)
            : [];

        var headerArtifacts = DeserializeHeaderArtifacts(context.Get("header_artifacts_json"));
        var findings = new List<object>();

        var testedCount = 0;
        var successCount = 0;
        var failureCount = 0;
        var findingCount = 0;
        var authRedirectTargetCount = 0;
        var targetsUsingCapturedCookies = 0;

        var contextCookieHeader = context.AuthCookies.Count > 0
            ? string.Join("; ", context.AuthCookies)
            : string.Empty;
        var inputCookieHeader = request.Inputs.TryGetValue("cookies", out var inputCookies) && !string.IsNullOrWhiteSpace(inputCookies)
            ? inputCookies
            : string.Empty;
        var authHeader = request.Inputs.TryGetValue("authHeader", out var inputAuthHeader) && !string.IsNullOrWhiteSpace(inputAuthHeader)
            ? inputAuthHeader
            : hasContextAuthHeader
                ? contextAuthHeader
                : string.Empty;

        var contextCookies = ParseCookieHeader(contextCookieHeader);
        var inputCookieMap = ParseCookieHeader(inputCookieHeader);
        Dictionary<string, string> effectiveCookies;
        string cookieHeader;
        string cookieSource;
        if (context.IsAuthenticated && contextCookies.Count > 0)
        {
            effectiveCookies = new Dictionary<string, string>(contextCookies, StringComparer.OrdinalIgnoreCase);
            cookieSource = "context-auth";

            // Keep authenticated session cookies from context; only supplement missing keys from input.
            if (inputCookieMap.Count > 0)
            {
                foreach (var kvp in inputCookieMap)
                {
                    if (!effectiveCookies.ContainsKey(kvp.Key))
                        effectiveCookies[kvp.Key] = kvp.Value;
                }

                if (!string.Equals(inputCookieHeader, contextCookieHeader, StringComparison.Ordinal))
                    evidenceRecord.AddDecision("LFI cookie selection: using authenticated context cookies and supplementing missing input cookies.");
            }
        }
        else if (inputCookieMap.Count > 0)
        {
            effectiveCookies = new Dictionary<string, string>(inputCookieMap, StringComparer.OrdinalIgnoreCase);
            cookieSource = "input";
        }
        else if (contextCookies.Count > 0)
        {
            effectiveCookies = new Dictionary<string, string>(contextCookies, StringComparer.OrdinalIgnoreCase);
            cookieSource = "context";
        }
        else
        {
            effectiveCookies = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            cookieSource = "none";
        }
        cookieHeader = BuildCookieHeader(effectiveCookies);

        var detectedOs = (context.Get("detected_os") ?? string.Empty).Trim();
        var payloadListType = ResolvePayloadListType(request.Inputs, detectedOs);
        evidenceRecord.AddDecision($"LFI payload set selected: '{payloadListType}' (detected_os='{(string.IsNullOrWhiteSpace(detectedOs) ? "unknown" : detectedOs)}').");
        evidenceRecord.AddDecision($"LFI cookie source: {cookieSource}.");
        if (!string.IsNullOrWhiteSpace(authHeader))
            evidenceRecord.AddDecision("LFI auth header context detected and will be replayed.");
        if (capturedRequestCookies.Count > 0 && !string.IsNullOrWhiteSpace(captureJsonlPath))
        {
            evidenceRecord.AddDecision(
                $"LFI capture-cookie replay enabled from '{captureJsonlPath}' ({capturedRequestCookies.Count} captured request entries).");
        }
        var effectiveSecurityCookie = TryGetCookieValue(effectiveCookies, "security");
        if (!string.IsNullOrWhiteSpace(effectiveSecurityCookie))
        {
            evidenceRecord.AddDecision($"LFI cookie context: security={effectiveSecurityCookie}.");
            Logger.Info($"LfiTask: detected cookie security={effectiveSecurityCookie}.", ids);
            if (!effectiveSecurityCookie.Equals("low", StringComparison.OrdinalIgnoreCase))
            {
                evidenceRecord.AddFact(
                    $"[lfi] Security cookie is '{effectiveSecurityCookie}'. LFI findings may be reduced unless security is set to 'low'.");
            }
        }
        else
        {
            evidenceRecord.AddFact("[lfi] Security cookie not found in effective cookie header.");
        }
        evidenceRecord.AddDecision($"Prepared {targets.Count} LFI target(s) for testing.");

        foreach (var target in targets)
        {
            if (cancellationToken.IsCancellationRequested)
                break;

            var targetCookies = new Dictionary<string, string>(effectiveCookies, StringComparer.OrdinalIgnoreCase);
            var capturedCookiesForTarget = SelectBestCapturedCookies(
                capturedRequestCookies,
                target.EndpointUrl,
                target.HttpMethod);
            if (capturedCookiesForTarget.Count > 0)
            {
                foreach (var kvp in capturedCookiesForTarget)
                    targetCookies[kvp.Key] = kvp.Value;
                targetsUsingCapturedCookies++;
            }
            var targetCookieHeader = BuildCookieHeader(targetCookies);

            var toolInputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["url"] = target.UrlTemplate,
                ["parameterName"] = target.ParameterName,
                ["httpMethod"] = target.HttpMethod,
                ["payloadListType"] = payloadListType
            };

            if (!string.IsNullOrWhiteSpace(target.BodyTemplate))
                toolInputs["bodyTemplate"] = target.BodyTemplate;

            if (!string.IsNullOrWhiteSpace(targetCookieHeader))
                toolInputs["cookies"] = targetCookieHeader;
            if (!string.IsNullOrWhiteSpace(authHeader))
                toolInputs["authHeader"] = authHeader;

            var headersText = SelectBestHeaders(headerArtifacts, target.EndpointUrl, target.HttpMethod);
            if (!string.IsNullOrWhiteSpace(headersText))
                toolInputs["headersText"] = headersText;

            if (request.Inputs.TryGetValue("timeoutSeconds", out var timeoutSeconds) && !string.IsNullOrWhiteSpace(timeoutSeconds))
                toolInputs["timeoutSeconds"] = timeoutSeconds;
            if (request.Inputs.TryGetValue("lfiPayloadLimit", out var payloadLimit) && !string.IsNullOrWhiteSpace(payloadLimit))
                toolInputs["payloadLimit"] = payloadLimit;

            Logger.Info(
                $"LfiTask: testing endpoint='{target.EndpointUrl}' method={target.HttpMethod} param='{target.ParameterName}' payloads={payloadListType}.",
                ids);

            ReportProgress(progress, "tool-start",
                $"LFI test: {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}'.", ids);

            var toolRequest = new ToolRunRequest(
                tool.Metadata.ToolId,
                toolInputs,
                request.SafetyPolicy,
                ids,
                request.WorkingDirectory);

            var toolResult = await tool.ExecuteAsync(toolRequest, context, cancellationToken).ConfigureAwait(false);
            evidenceRecord.AddToolRun(toolResult);
            testedCount++;

            if (toolResult.Status is ToolRunStatus.Success or ToolRunStatus.Partial)
                successCount++;
            else
                failureCount++;

            var authRedirectsForTarget = 0;
            if (toolResult.ParsedData?.TryGetValue("authRedirectResponses", out var authRedirectRaw) == true)
                _ = int.TryParse(authRedirectRaw, out authRedirectsForTarget);
            if (authRedirectsForTarget > 0)
            {
                authRedirectTargetCount++;
                evidenceRecord.AddFact(
                    $"[lfi] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': auth redirect signals observed ({authRedirectsForTarget}).");
            }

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
                    $"[lfi] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': {targetFindingCount} LFI signal(s).");
            }
            else if (toolResult.Status is ToolRunStatus.Success or ToolRunStatus.Partial)
            {
                evidenceRecord.AddFact(
                    $"[lfi] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': no LFI signal detected.");
            }
            else
            {
                evidenceRecord.AddFact(
                    $"[lfi] {target.EndpointUrl} [{target.HttpMethod}] param '{target.ParameterName}': tool status={toolResult.Status}.");
            }

            ReportProgress(progress, "tool-complete",
                $"LFI test completed for '{target.ParameterName}' with status {toolResult.Status}.", ids);
        }

        if (targetsUsingCapturedCookies > 0)
        {
            evidenceRecord.AddDecision(
                $"Applied captured-request cookie replay on {targetsUsingCapturedCookies}/{testedCount} LFI target(s).");
        }

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("lfi_findings_json", findings.Count > 0 ? JsonSerializer.Serialize(findings) : "[]"),
            ContextPatch.Set("lfi_targets_tested", testedCount.ToString()),
            ContextPatch.Set("lfi_payload_list_used", payloadListType),
            ContextPatch.Set("lfi_auth_redirect_targets", authRedirectTargetCount.ToString())
        };

        if (testedCount == 0)
        {
            var noTargetsSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted LFI testing.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "No LFI targets were tested.",
                RecommendedNextTasks: [],
                ContextPatchProposals: contextPatches);

            return BuildFailure("lfi-task", TaskRunStatus.Failed, evidenceRecord, noTargetsSummary, contextPatches, ids, startedAt);
        }

        var finalStatus = successCount == 0
            ? TaskRunStatus.Failed
            : authRedirectTargetCount == testedCount && findingCount == 0 && testedCount > 0
                ? TaskRunStatus.Partial
            : failureCount > 0
                ? TaskRunStatus.Partial
                : TaskRunStatus.Succeeded;

        var summary = new TaskExecutionSummary(
            FinalStatus: finalStatus,
            WhatAttempted: $"LFI testing against {testedCount} parameter target(s).",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed:
                $"Tested {testedCount} target(s). Successful executions: {successCount}. " +
                $"Failed executions: {failureCount}. Findings: {findingCount}. " +
                $"Payload set: {payloadListType}. Auth-redirect targets: {authRedirectTargetCount}.",
            RecommendedNextTasks: [],
            ContextPatchProposals: contextPatches);

        if (finalStatus == TaskRunStatus.Failed)
            return BuildFailure("lfi-task", TaskRunStatus.Failed, evidenceRecord, summary, contextPatches, ids, startedAt);
        if (finalStatus == TaskRunStatus.Partial)
            return BuildFailure("lfi-task", TaskRunStatus.Partial, evidenceRecord, summary, contextPatches, ids, startedAt);

        return BuildSuccess("lfi-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static string ResolvePayloadListType(
        IReadOnlyDictionary<string, string> inputs,
        string detectedOs)
    {
        if (inputs.TryGetValue("lfiPayloadList", out var fromInput) && !string.IsNullOrWhiteSpace(fromInput))
        {
            var normalized = fromInput.Trim().ToLowerInvariant();
            if (normalized is "linux" or "windows" or "both")
                return normalized;
        }

        if (detectedOs.Equals("linux", StringComparison.OrdinalIgnoreCase))
            return "linux";
        if (detectedOs.Equals("windows", StringComparison.OrdinalIgnoreCase))
            return "windows";

        return "both";
    }

    private static int TryAppendFindings(List<object> target, string findingsJson, ParameterTarget lfiTarget)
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
                    page = lfiTarget.PageUrl,
                    endpoint = lfiTarget.EndpointUrl,
                    method = lfiTarget.HttpMethod,
                    parameter = lfiTarget.ParameterName,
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

    private static bool TryResolveCaptureJsonlPath(
        IReadOnlyDictionary<string, string> inputs,
        out string? captureJsonlPath)
    {
        captureJsonlPath = null;
        if (!inputs.TryGetValue(CapturedRequestsJsonlInputKey, out var rawPath) ||
            string.IsNullOrWhiteSpace(rawPath))
            return false;

        var trimmed = rawPath.Trim();
        if (!File.Exists(trimmed))
            return false;

        captureJsonlPath = trimmed;
        return true;
    }

    private static List<CapturedRequestCookie> LoadCapturedRequestCookies(string captureJsonlPath)
    {
        var requests = new List<CapturedRequestCookie>();
        foreach (var line in File.ReadLines(captureJsonlPath))
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            if (!TryParseCapturedRequestCookies(line, out var request))
                continue;

            if (request.Cookies.Count == 0)
                continue;

            requests.Add(request);
        }

        return requests;
    }

    private static bool TryParseCapturedRequestCookies(string jsonLine, out CapturedRequestCookie request)
    {
        request = default!;
        try
        {
            using var doc = JsonDocument.Parse(jsonLine);
            var root = doc.RootElement;
            if (!root.TryGetProperty("request", out var requestEl) || requestEl.ValueKind != JsonValueKind.Object)
                return false;

            var method = requestEl.TryGetProperty("method", out var methodEl)
                ? (methodEl.GetString() ?? "GET").Trim().ToUpperInvariant()
                : "GET";
            var url = requestEl.TryGetProperty("url", out var urlEl)
                ? (urlEl.GetString() ?? string.Empty).Trim()
                : string.Empty;
            if (string.IsNullOrWhiteSpace(url))
                return false;

            var cookies = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (requestEl.TryGetProperty("headers", out var headersEl) &&
                headersEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var headerEl in headersEl.EnumerateArray())
                {
                    if (headerEl.ValueKind != JsonValueKind.Object)
                        continue;

                    var name = headerEl.TryGetProperty("name", out var nameEl)
                        ? nameEl.GetString() ?? string.Empty
                        : string.Empty;
                    var value = headerEl.TryGetProperty("value", out var valueEl)
                        ? valueEl.GetString() ?? string.Empty
                        : string.Empty;

                    if (!name.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
                        continue;

                    AddCookiePairs(cookies, value);
                }
            }

            if (root.TryGetProperty("response", out var responseEl) &&
                responseEl.ValueKind == JsonValueKind.Object &&
                responseEl.TryGetProperty("headers", out var responseHeadersEl) &&
                responseHeadersEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var headerEl in responseHeadersEl.EnumerateArray())
                {
                    if (headerEl.ValueKind != JsonValueKind.Object)
                        continue;

                    var headerName = headerEl.TryGetProperty("name", out var nameEl)
                        ? nameEl.GetString() ?? string.Empty
                        : string.Empty;
                    if (!headerName.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var setCookieValue = headerEl.TryGetProperty("value", out var valueEl)
                        ? valueEl.GetString() ?? string.Empty
                        : string.Empty;
                    AddSetCookiePair(cookies, setCookieValue);
                }
            }

            request = new CapturedRequestCookie(
                Url: url,
                Method: string.IsNullOrWhiteSpace(method) ? "GET" : method,
                Cookies: cookies);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void AddCookiePairs(IDictionary<string, string> destination, string? headerValue)
    {
        if (string.IsNullOrWhiteSpace(headerValue))
            return;

        foreach (var segment in headerValue.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = segment.Trim();
            if (trimmed.Length == 0)
                continue;

            var idx = trimmed.IndexOf('=');
            if (idx <= 0)
                continue;

            var name = trimmed[..idx].Trim();
            var value = trimmed[(idx + 1)..].Trim();
            if (name.Length == 0 || value.Length == 0)
                continue;

            destination[name] = value;
        }
    }

    private static void AddSetCookiePair(IDictionary<string, string> destination, string? setCookieHeaderValue)
    {
        if (string.IsNullOrWhiteSpace(setCookieHeaderValue))
            return;

        var firstSegment = setCookieHeaderValue.Split(';', 2)[0].Trim();
        if (firstSegment.Length == 0)
            return;

        var idx = firstSegment.IndexOf('=');
        if (idx <= 0)
            return;

        var name = firstSegment[..idx].Trim();
        var value = firstSegment[(idx + 1)..].Trim();
        if (name.Length == 0 || value.Length == 0)
            return;

        destination[name] = value;
    }

    private static Dictionary<string, string> SelectBestCapturedCookies(
        IReadOnlyList<CapturedRequestCookie> capturedRequests,
        string endpointUrl,
        string targetMethod)
    {
        if (capturedRequests.Count == 0 || !Uri.TryCreate(endpointUrl, UriKind.Absolute, out var endpointUri))
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var bestScore = -1;
        Dictionary<string, string>? bestCookies = null;
        var normalizedTargetMethod = string.IsNullOrWhiteSpace(targetMethod)
            ? "GET"
            : targetMethod.Trim().ToUpperInvariant();

        for (var i = capturedRequests.Count - 1; i >= 0; i--)
        {
            var captured = capturedRequests[i];
            if (captured.Cookies.Count == 0)
                continue;
            if (!Uri.TryCreate(captured.Url, UriKind.Absolute, out var capturedUri))
                continue;
            if (!string.Equals(capturedUri.Scheme, endpointUri.Scheme, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(capturedUri.Host, endpointUri.Host, StringComparison.OrdinalIgnoreCase) ||
                capturedUri.Port != endpointUri.Port)
            {
                continue;
            }

            var score = 10;
            if (string.Equals(capturedUri.AbsolutePath, endpointUri.AbsolutePath, StringComparison.OrdinalIgnoreCase))
                score += 30;
            else if (endpointUri.AbsolutePath.StartsWith(capturedUri.AbsolutePath, StringComparison.OrdinalIgnoreCase) ||
                     capturedUri.AbsolutePath.StartsWith(endpointUri.AbsolutePath, StringComparison.OrdinalIgnoreCase))
                score += 15;

            if (string.Equals(captured.Method, normalizedTargetMethod, StringComparison.OrdinalIgnoreCase))
                score += 10;
            if (captured.Cookies.ContainsKey("PHPSESSID"))
                score += 5;
            if (captured.Cookies.ContainsKey("security"))
                score += 5;

            if (score <= bestScore)
                continue;

            bestScore = score;
            bestCookies = new Dictionary<string, string>(captured.Cookies, StringComparer.OrdinalIgnoreCase);
            if (bestScore >= 60)
                break;
        }

        return bestCookies ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    private static Dictionary<string, string> ParseCookieHeader(string? cookieHeader)
    {
        var cookies = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(cookieHeader))
            return cookies;

        foreach (var segment in cookieHeader.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = segment.Trim();
            if (trimmed.Length == 0)
                continue;

            var idx = trimmed.IndexOf('=');
            if (idx <= 0)
                continue;

            var name = trimmed[..idx].Trim();
            var value = trimmed[(idx + 1)..].Trim();
            if (name.Length == 0 || value.Length == 0)
                continue;

            cookies[name] = value;
        }

        return cookies;
    }

    private static string BuildCookieHeader(IReadOnlyDictionary<string, string> cookies)
    {
        if (cookies.Count == 0)
            return string.Empty;

        return string.Join("; ", cookies.Select(kvp => $"{kvp.Key}={kvp.Value}"));
    }

    private static string? TryGetCookieValue(IReadOnlyDictionary<string, string> cookies, string cookieName)
    {
        if (string.IsNullOrWhiteSpace(cookieName))
            return null;

        return cookies.TryGetValue(cookieName, out var value) && !string.IsNullOrWhiteSpace(value)
            ? value
            : null;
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

    private sealed record HeaderArtifactCapture(
        string Url,
        string HeadersText);

    private sealed record CapturedRequestCookie(
        string Url,
        string Method,
        Dictionary<string, string> Cookies);
}
