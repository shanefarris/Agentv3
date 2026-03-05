using System.Text.Json;
using System.Text;
using System.Text.RegularExpressions;
using HtmlAgilityPack;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// ClientSideInvestigatorTask analyzes the HTML/JavaScript of every page captured by a preceding
/// WebCrawlTask, using three focused tools in sequence per page:
///
///   1. ParameterAndFormFinderTool — extracts forms, parameters, and detects login forms (no AI)
///   2. JsDependencyScannerTool   — detects outdated/deprecated JS libraries (no AI)
///   3. HtmlScriptAnalysisTool    — AI-driven analysis for exposed secrets and misconfigurations
///
/// Input (from AgentContext): "html_artifacts_json" — JSON array of {Url, Html} produced by
/// WebCrawlTask after running HtmlLinkExtractorTool.
///
/// Output (ContextPatches):
///   "client_side_findings_json" — all security findings aggregated across all pages
///   "js_dependencies_json"      — all JS library detections across all pages
///   "login_page_candidates"     — newline-joined absolute URLs of pages with login forms
///                                  (set only when at least one login form is discovered)
/// </summary>
public sealed class ClientSideInvestigatorTask : TaskBase
{
    private const string HtmlScriptToolId  = "html-script-analysis-tool";
    private const string JsDepsToolId      = "js-dependency-scanner-tool";
    private const string ParamFormToolId   = "parameter-form-finder-tool";
    private const string SqlInjectionTaskId = "sql-injection-task";
    private const string LfiTaskId          = "lfi-task";
    private const string XssTaskId          = "xss-task";
    private const string FileUploadTaskId   = "file-upload-task";
    private const string SelectedTestPagesInputKey = "selected_test_pages_json";
    private const string CapturedRequestsJsonlInputKey = "captured_requests_jsonl";
    private const string SqlInjectionPlaceholder = "INJECT_HERE";
    private static readonly JsonSerializerOptions CaseInsensitiveJson = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public ClientSideInvestigatorTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "client-side-investigator-task",
        Name: "Client-Side Investigator",
        Category: "client-side-analysis",
        Description: "Analyses the HTML/JavaScript of discovered pages to find exposed secrets, " +
                     "outdated libraries, login forms, and server parameters.",
        RequiredContextKeys: [],
        SuccessCriteria: ["At least one page was analysed by at least one tool."],
        FailureCriteria:
        [
            "No HTML artifacts available in context (WebCrawlTask must run first).",
            "All tools failed for all pages."
        ],
        AllowedToolIds: [HtmlScriptToolId, JsDepsToolId, ParamFormToolId],
        Impact: ImpactLevel.Passive,
        MaxToolRetries: 0,
        MaxDuration: TimeSpan.FromMinutes(10));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        var hasHtmlArtifacts = !string.IsNullOrWhiteSpace(context.Get("html_artifacts_json"));
        var hasCapturedRequests = TryResolveCaptureJsonlPath(request.Inputs, out _);

        if (!hasHtmlArtifacts && !hasCapturedRequests)
        {
            error = "No HTML artifacts or captured request JSONL found. Provide crawl HTML artifacts or 'captured_requests_jsonl'.";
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

        // Deserialize page captures from context (capped to avoid excessive AI calls)
        var captures = DeserializeCaptures(context.Get("html_artifacts_json") ?? string.Empty);
        var capturedRequests = TryResolveCaptureJsonlPath(request.Inputs, out var captureJsonlPath)
            ? LoadCapturedRequests(captureJsonlPath!)
            : [];
        var hasSelectedPageFilter = TryGetSelectedPagesFilter(request.Inputs, out var selectedPages);
        if (hasSelectedPageFilter)
        {
            var captureBefore = captures.Count;
            captures = captures
                .Where(c => IsUrlSelected(c.Url, selectedPages))
                .ToList();
            var requestBefore = capturedRequests.Count;
            capturedRequests = capturedRequests
                .Where(c => IsUrlSelected(c.Url, selectedPages))
                .ToList();
            evidenceRecord.AddDecision(
                $"Selected-page filter active: kept {captures.Count}/{captureBefore} HTML page(s), {capturedRequests.Count}/{requestBefore} captured request(s).");
        }

        var capturesBeforeLogoutFilter = captures.Count;
        captures = captures
            .Where(c => !LooksLikeLogoutUrl(c.Url))
            .ToList();
        var requestsBeforeLogoutFilter = capturedRequests.Count;
        capturedRequests = capturedRequests
            .Where(c => !LooksLikeLogoutUrl(c.Url))
            .ToList();
        var skippedLogoutPages = capturesBeforeLogoutFilter - captures.Count;
        var skippedLogoutRequests = requestsBeforeLogoutFilter - capturedRequests.Count;
        if (skippedLogoutPages > 0 || skippedLogoutRequests > 0)
        {
            evidenceRecord.AddDecision(
                $"Skipped {skippedLogoutPages} logout/signout HTML page(s) and {skippedLogoutRequests} captured request(s) to preserve authenticated session state.");
        }

        if (captures.Count == 0 && capturedRequests.Count > 0)
        {
            var proxyHtmlCaptures = BuildHtmlCapturesFromCapturedResponses(capturedRequests);
            if (proxyHtmlCaptures.Count > 0)
            {
                captures = proxyHtmlCaptures;
                evidenceRecord.AddDecision($"Synthesized {captures.Count} HTML page(s) from captured proxy responses.");
            }
        }

        Logger.Info($"ClientSideInvestigatorTask: analysing {captures.Count} HTML page(s) and {capturedRequests.Count} captured request(s).", ids);
        evidenceRecord.AddDecision($"Analysing {captures.Count} captured HTML page(s).");
        if (capturedRequests.Count > 0 && !string.IsNullOrWhiteSpace(captureJsonlPath))
        {
            evidenceRecord.AddDecision(
                $"Capture-driven analysis enabled from '{captureJsonlPath}' ({capturedRequests.Count} request(s)).");
        }

        // Resolve the three tools (null = not registered; tool execution is simply skipped)
        var paramFormTool  = GetAllowedTool(ParamFormToolId,  ids);
        var jsDependsTool  = GetAllowedTool(JsDepsToolId,     ids);
        var htmlScriptTool = GetAllowedTool(HtmlScriptToolId, ids);

        var allFindings      = new List<object>();
        var allDependencies  = new List<object>();
        var loginCandidates  = new List<string>();
        var sqlTargets       = new List<SqlParameterTarget>();
        var fileUploadTargets = new List<FileUploadTarget>();
        var suspiciousLoginFormPages = 0;
        var headerArtifacts  = DeserializeHeaderArtifacts(context.Get("header_artifacts_json"));
        var proxyCookies     = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pagesAnalysed    = 0;
        var requestsAnalysed = 0;

        if (capturedRequests.Count > 0)
        {
            requestsAnalysed = capturedRequests.Count;
            TryCollectSqlTargetsFromCapturedRequests(capturedRequests, sqlTargets, loginCandidates);
            TryCollectFileUploadTargetsFromCapturedRequests(capturedRequests, fileUploadTargets);
            proxyCookies = ExtractProxyCookies(capturedRequests);
            foreach (var capturedRequest in capturedRequests)
            {
                if (string.IsNullOrWhiteSpace(capturedRequest.HeadersText))
                    continue;

                headerArtifacts.Add(new HeaderArtifactCapture(
                    Url: capturedRequest.Url,
                    HeadersText: capturedRequest.HeadersText));
            }

            evidenceRecord.AddFact($"Capture artifacts analysed: {capturedRequests.Count} request(s).");
            if (sqlTargets.Count > 0)
                evidenceRecord.AddFact($"Capture-derived SQLi candidate target(s): {sqlTargets.Count}.");
            if (proxyCookies.Count > 0)
            {
                evidenceRecord.AddFact($"Capture-derived auth/session cookie(s): {proxyCookies.Count}.");
                evidenceRecord.AddDecision("Promoted proxy-captured auth/session cookies into context for downstream tasks.");
            }
        }

        foreach (var capture in captures)
        {
            if (cancellationToken.IsCancellationRequested) break;

            var baseInputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["url"]  = capture.Url,
                ["html"] = capture.Html
            };

            // Fallback extraction directly from HTML keeps upload-target discovery resilient even
            // when tool JSON serialization shape varies.
            var uploadTargetsBeforeHtmlFallback = fileUploadTargets.Count;
            TryCollectFileUploadTargetsFromHtml(capture.Url, capture.Html, fileUploadTargets);
            if (fileUploadTargets.Count > uploadTargetsBeforeHtmlFallback)
            {
                evidenceRecord.AddFact(
                    $"[upload-targets] {capture.Url}: +{fileUploadTargets.Count - uploadTargetsBeforeHtmlFallback} target(s) inferred from raw HTML.");
            }

            // ── 1. Parameter & Form Finder ────────────────────────────────
            if (paramFormTool is not null)
            {
                var result = await RunToolAsync(paramFormTool, baseInputs, request, context, ids,
                    progress, cancellationToken).ConfigureAwait(false);
                evidenceRecord.AddToolRun(result);

                if (result.IsSuccess && result.ParsedData is not null)
                {
                    var hasLoginForm =
                        result.ParsedData.TryGetValue("hasLoginForm", out var hasLogin) &&
                        hasLogin.Equals("true", StringComparison.OrdinalIgnoreCase);

                    Logger.Info(
                        $"ClientSideInvestigatorTask[param-form]: page='{capture.Url}' hasLoginForm={hasLoginForm}.",
                        ids);

                    if (hasLoginForm)
                    {
                        if (!LooksLikeLogoutUrl(capture.Url) &&
                            (!Uri.TryCreate(capture.Url, UriKind.Absolute, out var captureUri) ||
                             !LooksLikeLoginPath(captureUri.AbsolutePath, "GET")))
                        {
                            suspiciousLoginFormPages++;
                        }

                        var candidate = ResolveLoginCandidate(
                            result.ParsedData.GetValueOrDefault("loginFormAction", string.Empty),
                            capture.Url);
                        if (!string.IsNullOrEmpty(candidate))
                        {
                            loginCandidates.Add(candidate);
                            evidenceRecord.AddFact($"[param-form] Login form discovered at '{candidate}'.");
                            Logger.Info(
                                $"ClientSideInvestigatorTask[param-form]: login form candidate='{candidate}' from page='{capture.Url}'.",
                                ids);
                        }
                    }

                    var formsSummary = result.ParsedData.GetValueOrDefault("summary", string.Empty);
                    if (!string.IsNullOrEmpty(formsSummary))
                        evidenceRecord.AddFact($"[param-form] {capture.Url}: {formsSummary}");

                    TryCollectSqlTargets(capture.Url, result.ParsedData, sqlTargets);
                    var uploadTargetsBeforeParsedForms = fileUploadTargets.Count;
                    TryCollectFileUploadTargets(capture.Url, result.ParsedData, fileUploadTargets);
                    if (fileUploadTargets.Count > uploadTargetsBeforeParsedForms)
                    {
                        evidenceRecord.AddFact(
                            $"[upload-targets] {capture.Url}: +{fileUploadTargets.Count - uploadTargetsBeforeParsedForms} target(s) extracted from parsed forms.");
                    }
                }
                else
                {
                    Logger.Warning(
                        $"ClientSideInvestigatorTask[param-form]: tool status={result.Status} for page='{capture.Url}'.",
                        ids);
                }
            }

            // ── 2. JS Dependency Scanner ──────────────────────────────────
            if (jsDependsTool is not null)
            {
                var result = await RunToolAsync(jsDependsTool, baseInputs, request, context, ids,
                    progress, cancellationToken).ConfigureAwait(false);
                evidenceRecord.AddToolRun(result);

                if (result.IsSuccess && result.ParsedData is not null)
                {
                    if (result.ParsedData.TryGetValue("dependenciesJson", out var depsJson) &&
                        !string.IsNullOrEmpty(depsJson) && depsJson != "[]")
                    {
                        TryAppendJson(allDependencies, depsJson, capture.Url);
                    }

                    var outdatedStr = result.ParsedData.GetValueOrDefault("outdatedCount", "0");
                    if (int.TryParse(outdatedStr, out var outdated) && outdated > 0)
                        evidenceRecord.AddFact($"[js-deps] {capture.Url}: {outdated} outdated library(s) detected.");
                    else
                    {
                        var depSummary = result.ParsedData.GetValueOrDefault("summary", string.Empty);
                        if (!string.IsNullOrEmpty(depSummary))
                            evidenceRecord.AddFact($"[js-deps] {capture.Url}: {depSummary}");
                    }
                }
            }

            // ── 3. HTML & Script Analyser (AI — runs last) ────────────────
            if (htmlScriptTool is not null)
            {
                var result = await RunToolAsync(htmlScriptTool, baseInputs, request, context, ids,
                    progress, cancellationToken).ConfigureAwait(false);
                evidenceRecord.AddToolRun(result);

                if (result.IsSuccess && result.ParsedData is not null)
                {
                    if (result.ParsedData.TryGetValue("findingsJson", out var findingsJson) &&
                        !string.IsNullOrEmpty(findingsJson) && findingsJson != "[]")
                    {
                        TryAppendJson(allFindings, findingsJson, capture.Url);
                    }

                    var aiSummary = result.ParsedData.GetValueOrDefault("summary", string.Empty);
                    if (!string.IsNullOrEmpty(aiSummary))
                        evidenceRecord.AddFact($"[client-side] {capture.Url}: {aiSummary}");
                }
            }

            pagesAnalysed++;
        }

        evidenceRecord.AddFact($"Client-side investigation complete. HTML pages analysed: {pagesAnalysed}. Captured requests analysed: {requestsAnalysed}.");
        if (loginCandidates.Count > 0)
            evidenceRecord.AddFact($"Login form(s) discovered: {string.Join(", ", loginCandidates)}");
        if (suspiciousLoginFormPages > 0)
            evidenceRecord.AddFact($"Potential stale auth detected: login form observed on {suspiciousLoginFormPages} non-login page(s).");
        if (sqlTargets.Count > 0)
            evidenceRecord.AddFact($"SQLi candidate parameter target(s): {sqlTargets.Count}.");
        if (fileUploadTargets.Count > 0)
            evidenceRecord.AddFact($"File-upload candidate target(s): {fileUploadTargets.Count}.");

        if (pagesAnalysed == 0 && requestsAnalysed == 0 && sqlTargets.Count == 0)
        {
            var failSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: $"Attempted client-side analysis of {captures.Count} page(s) and {capturedRequests.Count} captured request(s).",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: "No pages or captured requests could be analysed.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);
            return BuildFailure("client-side-investigator-task", TaskRunStatus.Failed,
                evidenceRecord, failSummary, [], ids, startedAt);
        }

        // Build context patches
        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("client_side_findings_json",
                allFindings.Count > 0 ? JsonSerializer.Serialize(allFindings) : "[]"),
            ContextPatch.Set("js_dependencies_json",
                allDependencies.Count > 0 ? JsonSerializer.Serialize(allDependencies) : "[]"),
            ContextPatch.Set("sql_parameter_targets_json",
                sqlTargets.Count > 0
                    ? JsonSerializer.Serialize(DeduplicateSqlTargets(sqlTargets))
                    : "[]"),
            ContextPatch.Set("file_upload_targets_json",
                fileUploadTargets.Count > 0
                    ? JsonSerializer.Serialize(DeduplicateFileUploadTargets(fileUploadTargets))
                    : "[]"),
            ContextPatch.Set("auth_session_likely_stale", suspiciousLoginFormPages > 0 ? "true" : "false")
        };

        if (headerArtifacts.Count > 0)
        {
            contextPatches.Add(ContextPatch.Set(
                "header_artifacts_json",
                JsonSerializer.Serialize(DeduplicateHeaderArtifacts(headerArtifacts))));
        }

        if (proxyCookies.Count > 0)
        {
            var mergedAuthCookies = context.AuthCookies
                .Concat(proxyCookies)
                .Where(c => !string.IsNullOrWhiteSpace(c))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (mergedAuthCookies.Count > 0)
            {
                contextPatches.Add(ContextPatch.Set("auth_cookies", string.Join("\n", mergedAuthCookies)));
                contextPatches.Add(ContextPatch.Set("is_authenticated", "true"));
            }
        }

        if (loginCandidates.Count > 0)
            contextPatches.Add(ContextPatch.Set("login_page_candidates",
                string.Join("\n", loginCandidates.Distinct(StringComparer.OrdinalIgnoreCase))));

        var nextTasks = new List<string>();
        if (loginCandidates.Count > 0)
            nextTasks.Add("login-task");
        if (sqlTargets.Count > 0)
            nextTasks.Add(SqlInjectionTaskId);
        if (sqlTargets.Count > 0)
            nextTasks.Add(LfiTaskId);
        if (sqlTargets.Count > 0)
            nextTasks.Add(XssTaskId);
        if (fileUploadTargets.Count > 0)
            nextTasks.Add(FileUploadTaskId);
        if (nextTasks.Count == 0)
            nextTasks.Add("parameter-investigation-task");

        var succeeded = new TaskExecutionSummary(
            FinalStatus: TaskRunStatus.Succeeded,
            WhatAttempted: $"Client-side analysis of {pagesAnalysed} HTML page(s) and {requestsAnalysed} captured request(s).",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed: $"Analysed {pagesAnalysed} page(s) and {requestsAnalysed} captured request(s). " +
                                   $"{allFindings.Count} security finding(s). " +
                                   $"{loginCandidates.Count} login form(s) found. " +
                                   $"{sqlTargets.Count} SQLi target(s) prepared. " +
                                   $"{fileUploadTargets.Count} upload target(s) prepared.",
            RecommendedNextTasks: nextTasks,
            ContextPatchProposals: contextPatches);

        return BuildSuccess("client-side-investigator-task", evidenceRecord, succeeded,
            contextPatches, ids, startedAt);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static async Task<ToolRunResult> RunToolAsync(
        Abstractions.ITool tool,
        Dictionary<string, string> baseInputs,
        TaskRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken)
    {
        ReportProgress(progress, "tool-start", $"Executing '{tool.Metadata.Name}'.", ids);

        var toolRequest = new ToolRunRequest(
            tool.Metadata.ToolId,
            baseInputs,
            request.SafetyPolicy,
            ids,
            request.WorkingDirectory);

        var result = await tool.ExecuteAsync(toolRequest, context, cancellationToken)
            .ConfigureAwait(false);

        ReportProgress(progress, "tool-complete",
            $"Tool '{tool.Metadata.Name}' completed: {result.Status}.", ids);

        return result;
    }

    private static string ResolveLoginCandidate(string loginFormAction, string pageUrl)
    {
        if (string.IsNullOrWhiteSpace(loginFormAction))
            return pageUrl;

        if (Uri.TryCreate(loginFormAction, UriKind.Absolute, out _))
            return loginFormAction;

        if (Uri.TryCreate(pageUrl, UriKind.Absolute, out var baseUri) &&
            Uri.TryCreate(baseUri, loginFormAction, out var resolved))
            return resolved.AbsoluteUri;

        return pageUrl;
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

    private static List<CapturedRequest> LoadCapturedRequests(string captureJsonlPath)
    {
        var requests = new List<CapturedRequest>();
        foreach (var line in File.ReadLines(captureJsonlPath))
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            if (!TryParseCapturedRequest(line, out var request))
                continue;

            requests.Add(request);
        }

        return requests;
    }

    private static bool TryParseCapturedRequest(string jsonLine, out CapturedRequest request)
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

            var path = requestEl.TryGetProperty("path", out var pathEl)
                ? pathEl.GetString() ?? string.Empty
                : string.Empty;
            var httpVersion = requestEl.TryGetProperty("httpVersion", out var versionEl)
                ? versionEl.GetString() ?? "HTTP/1.1"
                : "HTTP/1.1";

            var headers = new List<(string Name, string Value)>();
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
                    if (string.IsNullOrWhiteSpace(name))
                        continue;

                    headers.Add((name.Trim(), value));
                }
            }

            var headersText = BuildCapturedRequestHeadersText(method, path, httpVersion, headers);
            var contentType = headers
                .FirstOrDefault(h => h.Name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                .Value;
            var cookies = new List<string>();
            foreach (var header in headers.Where(h => h.Name.Equals("Cookie", StringComparison.OrdinalIgnoreCase)))
                AddCookiePairs(cookies, header.Value);

            var bodyPreview = requestEl.TryGetProperty("bodyPreview", out var previewEl)
                ? previewEl.GetString() ?? string.Empty
                : string.Empty;
            if (string.IsNullOrWhiteSpace(bodyPreview) &&
                requestEl.TryGetProperty("bodyBase64", out var bodyBase64El) &&
                bodyBase64El.ValueKind == JsonValueKind.String)
            {
                bodyPreview = TryDecodeBase64Preview(bodyBase64El.GetString());
            }

            string? responseContentType = null;
            string responseBody = string.Empty;
            if (root.TryGetProperty("response", out var responseEl) && responseEl.ValueKind == JsonValueKind.Object)
            {
                if (responseEl.TryGetProperty("headers", out var responseHeadersEl) &&
                    responseHeadersEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var headerEl in responseHeadersEl.EnumerateArray())
                    {
                        if (headerEl.ValueKind != JsonValueKind.Object)
                            continue;

                        var headerName = headerEl.TryGetProperty("name", out var nameEl)
                            ? nameEl.GetString() ?? string.Empty
                            : string.Empty;
                        if (headerName.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
                        {
                            var setCookieValue = headerEl.TryGetProperty("value", out var setCookieValueEl)
                                ? setCookieValueEl.GetString() ?? string.Empty
                                : string.Empty;
                            AddSetCookiePair(cookies, setCookieValue);
                            continue;
                        }

                        if (headerName.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                        {
                            responseContentType = headerEl.TryGetProperty("value", out var valueEl)
                                ? valueEl.GetString()
                                : null;
                        }
                    }
                }

                if (responseEl.TryGetProperty("bodyBase64", out var responseBodyBase64El) &&
                    responseBodyBase64El.ValueKind == JsonValueKind.String)
                {
                    responseBody = TryDecodeBase64Body(responseBodyBase64El.GetString(), maxBytes: 131072);
                }

                if (string.IsNullOrWhiteSpace(responseBody) &&
                    responseEl.TryGetProperty("bodyPreview", out var responsePreviewEl))
                {
                    responseBody = responsePreviewEl.GetString() ?? string.Empty;
                }
            }

            request = new CapturedRequest(
                Url: url,
                Method: string.IsNullOrWhiteSpace(method) ? "GET" : method,
                ContentType: contentType,
                Body: bodyPreview,
                HeadersText: headersText,
                Cookies: cookies.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                ResponseContentType: responseContentType,
                ResponseBody: responseBody);

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string BuildCapturedRequestHeadersText(
        string method,
        string path,
        string httpVersion,
        IEnumerable<(string Name, string Value)> headers)
    {
        var sb = new StringBuilder();
        var normalizedMethod = string.IsNullOrWhiteSpace(method) ? "GET" : method.Trim().ToUpperInvariant();
        var normalizedPath = string.IsNullOrWhiteSpace(path) ? "/" : path;
        var normalizedVersion = string.IsNullOrWhiteSpace(httpVersion) ? "HTTP/1.1" : httpVersion;
        sb.AppendLine($"{normalizedMethod} {normalizedPath} {normalizedVersion}");

        foreach (var (name, value) in headers)
            sb.AppendLine($"{name}: {value}");

        return sb.ToString().TrimEnd();
    }

    private static string TryDecodeBase64Preview(string? bodyBase64)
    {
        if (string.IsNullOrWhiteSpace(bodyBase64))
            return string.Empty;

        try
        {
            var bytes = Convert.FromBase64String(bodyBase64);
            if (bytes.Length == 0)
                return string.Empty;

            var max = Math.Min(bytes.Length, 4096);
            return Encoding.UTF8.GetString(bytes, 0, max);
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string TryDecodeBase64Body(string? bodyBase64, int maxBytes)
    {
        if (string.IsNullOrWhiteSpace(bodyBase64))
            return string.Empty;

        try
        {
            var bytes = Convert.FromBase64String(bodyBase64);
            if (bytes.Length == 0)
                return string.Empty;

            var max = Math.Min(bytes.Length, Math.Max(4096, maxBytes));
            return Encoding.UTF8.GetString(bytes, 0, max);
        }
        catch
        {
            return string.Empty;
        }
    }

    private static void AddCookiePairs(ICollection<string> destination, string? headerValue)
    {
        if (string.IsNullOrWhiteSpace(headerValue))
            return;

        foreach (var segment in headerValue.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = segment.Trim();
            if (trimmed.Length == 0)
                continue;
            if (!trimmed.Contains('=', StringComparison.Ordinal))
                continue;
            destination.Add(trimmed);
        }
    }

    private static void AddSetCookiePair(ICollection<string> destination, string? setCookieHeaderValue)
    {
        if (string.IsNullOrWhiteSpace(setCookieHeaderValue))
            return;

        var firstSegment = setCookieHeaderValue.Split(';', 2)[0].Trim();
        if (firstSegment.Length == 0)
            return;
        if (!firstSegment.Contains('=', StringComparison.Ordinal))
            return;
        destination.Add(firstSegment);
    }

    private static void TryCollectSqlTargetsFromCapturedRequests(
        IReadOnlyList<CapturedRequest> capturedRequests,
        ICollection<SqlParameterTarget> targets,
        ICollection<string> loginCandidates)
    {
        foreach (var captured in capturedRequests)
        {
            if (LooksLikeLogoutUrl(captured.Url))
                continue;

            if (!Uri.TryCreate(captured.Url, UriKind.Absolute, out var requestUri))
                continue;

            var method = NormalizeHttpMethod(captured.Method);
            var endpointUri = new UriBuilder(requestUri) { Query = string.Empty, Fragment = string.Empty }.Uri;
            var pageUrl = endpointUri.AbsoluteUri;

            if (LooksLikeLoginPath(endpointUri.AbsolutePath, method))
                loginCandidates.Add(pageUrl);

            var queryPairs = ParseUrlEncodedPairs(requestUri.Query.StartsWith('?')
                ? requestUri.Query[1..]
                : requestUri.Query);

            foreach (var pair in queryPairs.Where(p => IsSqlQueryCandidateName(p.Name)))
            {
                targets.Add(new SqlParameterTarget(
                    PageUrl: pageUrl,
                    EndpointUrl: endpointUri.AbsoluteUri,
                    HttpMethod: "GET",
                    ParameterName: pair.Name,
                    ParameterLocation: "query",
                    UrlTemplate: BuildUrlTemplateWithParameter(requestUri, pair.Name),
                    BodyTemplate: null));
            }

            if (!method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(captured.Body) &&
                (captured.ContentType?.Contains("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ?? false))
            {
                var bodyPairs = ParseUrlEncodedPairs(captured.Body);
                var bodyCandidates = bodyPairs
                    .Where(p => IsSqlFormCandidate(p.Name, "text", isHidden: false))
                    .Select(p => p.Name)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                foreach (var parameterName in bodyCandidates)
                {
                    targets.Add(new SqlParameterTarget(
                        PageUrl: pageUrl,
                        EndpointUrl: endpointUri.AbsoluteUri,
                        HttpMethod: method,
                        ParameterName: parameterName,
                        ParameterLocation: "form",
                        UrlTemplate: endpointUri.AbsoluteUri,
                        BodyTemplate: BuildBodyTemplateFromPairs(bodyPairs, parameterName)));
                }
            }
        }
    }

    private static void TryCollectFileUploadTargetsFromCapturedRequests(
        IReadOnlyList<CapturedRequest> capturedRequests,
        ICollection<FileUploadTarget> targets)
    {
        foreach (var captured in capturedRequests)
        {
            if (LooksLikeLogoutUrl(captured.Url))
                continue;

            if (!Uri.TryCreate(captured.Url, UriKind.Absolute, out var requestUri))
                continue;

            var method = NormalizeHttpMethod(captured.Method);
            if (method == "GET")
                continue;

            var isMultipart = captured.ContentType?.Contains("multipart/form-data", StringComparison.OrdinalIgnoreCase) ?? false;
            if (!isMultipart && !LooksLikeMultipartBody(captured.Body))
                continue;

            var endpointUri = new UriBuilder(requestUri) { Query = string.Empty, Fragment = string.Empty }.Uri;
            var pageUrl = endpointUri.AbsoluteUri;
            var fields = ParseMultipartFields(captured.Body);
            var supportTemplate = BuildUploadBodyTemplateFromFields(fields);

            var fileFieldNames = fields
                .Where(f => f.IsFileField && !string.IsNullOrWhiteSpace(f.Name))
                .Select(f => f.Name.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var fileFieldName in fileFieldNames)
            {
                targets.Add(new FileUploadTarget(
                    PageUrl: pageUrl,
                    EndpointUrl: endpointUri.AbsoluteUri,
                    HttpMethod: method,
                    FileParameterName: fileFieldName,
                    BodyTemplate: supportTemplate,
                    FieldNameInferred: false,
                    FieldNameConfidence: "high",
                    CandidateFieldNames: fileFieldNames));
            }
        }
    }

    private static bool LooksLikeMultipartBody(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return false;

        return body.Contains("Content-Disposition: form-data", StringComparison.OrdinalIgnoreCase) &&
               body.Contains("name=\"", StringComparison.OrdinalIgnoreCase);
    }

    private static List<MultipartField> ParseMultipartFields(string? body)
    {
        var fields = new List<MultipartField>();
        if (string.IsNullOrWhiteSpace(body))
            return fields;

        var boundary = ExtractMultipartBoundary(body);
        if (string.IsNullOrWhiteSpace(boundary))
            return fields;

        var segments = body.Split(boundary, StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawSegment in segments)
        {
            var segment = rawSegment.Trim();
            if (segment.Length == 0 || segment == "--")
                continue;

            var headerBodySplit = segment.Split(new[] { "\r\n\r\n", "\n\n" }, StringSplitOptions.None);
            if (headerBodySplit.Length == 0)
                continue;

            var headerBlock = headerBodySplit[0];
            var content = headerBodySplit.Length > 1 ? headerBodySplit[1] : string.Empty;
            content = content.Trim().TrimEnd('-').Trim();

            var nameMatch = Regex.Match(headerBlock, "name=\"(?<name>[^\"]+)\"", RegexOptions.IgnoreCase);
            if (!nameMatch.Success)
                continue;

            var name = nameMatch.Groups["name"].Value.Trim();
            if (name.Length == 0)
                continue;

            var fileMatch = Regex.Match(headerBlock, "filename=\"(?<filename>[^\"]*)\"", RegexOptions.IgnoreCase);
            var isFileField = fileMatch.Success;
            fields.Add(new MultipartField(name, content, isFileField));
        }

        return fields;
    }

    private static string ExtractMultipartBoundary(string body)
    {
        var firstLine = body
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault();
        if (string.IsNullOrWhiteSpace(firstLine))
            return string.Empty;

        return firstLine.Trim();
    }

    private static string? BuildUploadBodyTemplateFromFields(IEnumerable<MultipartField> fields)
    {
        var parts = fields
            .Where(f => !f.IsFileField)
            .Where(f => !string.IsNullOrWhiteSpace(f.Name))
            .GroupBy(f => f.Name.Trim(), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Select(field =>
            {
                var name = field.Name.Trim();
                var value = string.IsNullOrWhiteSpace(field.Value) ? "1" : field.Value.Trim();
                return $"{Uri.EscapeDataString(name)}={Uri.EscapeDataString(value)}";
            })
            .ToList();

        return parts.Count == 0 ? null : string.Join("&", parts);
    }

    private static List<HtmlCapture> BuildHtmlCapturesFromCapturedResponses(IEnumerable<CapturedRequest> capturedRequests)
    {
        var bestByUrl = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var captured in capturedRequests)
        {
            if (!LooksLikeHtmlResponse(captured.ResponseContentType, captured.ResponseBody))
                continue;

            var normalizedUrl = NormalizePageUrl(captured.Url);
            if (string.IsNullOrWhiteSpace(normalizedUrl))
                continue;

            var html = captured.ResponseBody?.Trim() ?? string.Empty;
            if (html.Length == 0)
                continue;

            if (!bestByUrl.TryGetValue(normalizedUrl, out var existing) || html.Length > existing.Length)
                bestByUrl[normalizedUrl] = html;
        }

        return bestByUrl
            .OrderBy(kvp => kvp.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kvp => new HtmlCapture(kvp.Key, kvp.Value))
            .ToList();
    }

    private static bool LooksLikeHtmlResponse(string? contentType, string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return false;

        var normalizedType = contentType?.Split(';', 2)[0].Trim().ToLowerInvariant();
        if (normalizedType is "text/html" or "application/xhtml+xml")
            return true;

        var preview = body.TrimStart();
        return preview.StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase) ||
               preview.StartsWith("<html", StringComparison.OrdinalIgnoreCase) ||
               preview.Contains("<form", StringComparison.OrdinalIgnoreCase) ||
               preview.Contains("<input", StringComparison.OrdinalIgnoreCase);
    }

    private static bool LooksLikeLoginPath(string? absolutePath, string method)
    {
        if (string.IsNullOrWhiteSpace(absolutePath))
            return false;

        if (!(method.Equals("POST", StringComparison.OrdinalIgnoreCase) ||
              method.Equals("PUT", StringComparison.OrdinalIgnoreCase) ||
              method.Equals("PATCH", StringComparison.OrdinalIgnoreCase) ||
              method.Equals("GET", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        var path = absolutePath.Trim().ToLowerInvariant();
        return path.Contains("login", StringComparison.Ordinal) ||
               path.Contains("signin", StringComparison.Ordinal) ||
               path.Contains("auth", StringComparison.Ordinal) ||
               path.Contains("session", StringComparison.Ordinal);
    }

    private static bool LooksLikeLogoutUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
            return false;

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
        {
            var loweredRaw = rawUrl.Trim().ToLowerInvariant();
            return loweredRaw.Contains("logout", StringComparison.Ordinal) ||
                   loweredRaw.Contains("logoff", StringComparison.Ordinal) ||
                   loweredRaw.Contains("signout", StringComparison.Ordinal) ||
                   loweredRaw.Contains("sign-out", StringComparison.Ordinal);
        }

        var path = uri.AbsolutePath.ToLowerInvariant();
        if (path.Contains("logout", StringComparison.Ordinal) ||
            path.Contains("logoff", StringComparison.Ordinal) ||
            path.Contains("signout", StringComparison.Ordinal) ||
            path.Contains("sign-out", StringComparison.Ordinal))
        {
            return true;
        }

        var query = uri.Query;
        if (query.Length == 0)
            return false;

        var normalizedQuery = query.ToLowerInvariant();
        return normalizedQuery.Contains("logout", StringComparison.Ordinal) ||
               normalizedQuery.Contains("logoff", StringComparison.Ordinal) ||
               normalizedQuery.Contains("signout", StringComparison.Ordinal) ||
               normalizedQuery.Contains("sign-out", StringComparison.Ordinal);
    }

    private static List<NameValuePair> ParseUrlEncodedPairs(string? encoded)
    {
        var pairs = new List<NameValuePair>();
        if (string.IsNullOrWhiteSpace(encoded))
            return pairs;

        foreach (var segment in encoded.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = segment.Split('=', 2);
            var name = Uri.UnescapeDataString(parts[0]).Trim();
            if (string.IsNullOrWhiteSpace(name))
                continue;

            var value = parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : string.Empty;
            pairs.Add(new NameValuePair(name, value));
        }

        return pairs;
    }

    private static string BuildBodyTemplateFromPairs(IEnumerable<NameValuePair> pairs, string targetName)
    {
        var items = pairs
            .GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Select(p =>
            {
                var value = p.Name.Equals(targetName, StringComparison.OrdinalIgnoreCase)
                    ? SqlInjectionPlaceholder
                    : (string.IsNullOrWhiteSpace(p.Value) ? "1" : p.Value);
                return $"{Uri.EscapeDataString(p.Name)}={(value.Equals(SqlInjectionPlaceholder, StringComparison.Ordinal) ? SqlInjectionPlaceholder : Uri.EscapeDataString(value))}";
            })
            .ToList();

        if (!items.Any(i => i.StartsWith($"{Uri.EscapeDataString(targetName)}=", StringComparison.Ordinal)))
            items.Add($"{Uri.EscapeDataString(targetName)}={SqlInjectionPlaceholder}");

        return string.Join("&", items);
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

    private static List<HeaderArtifactCapture> DeduplicateHeaderArtifacts(IEnumerable<HeaderArtifactCapture> artifacts)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var deduped = new List<HeaderArtifactCapture>();
        foreach (var artifact in artifacts)
        {
            var key = $"{artifact.Url}|{artifact.HeadersText}";
            if (!seen.Add(key))
                continue;
            deduped.Add(artifact);
        }

        return deduped;
    }

    private static HashSet<string> ExtractProxyCookies(IEnumerable<CapturedRequest> capturedRequests)
    {
        var cookies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var captured in capturedRequests)
        {
            foreach (var cookie in captured.Cookies)
            {
                if (string.IsNullOrWhiteSpace(cookie))
                    continue;

                var separator = cookie.IndexOf('=');
                if (separator <= 0)
                    continue;

                var name = cookie[..separator].Trim();
                var value = cookie[(separator + 1)..].Trim();
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(value))
                    continue;

                if (!LooksLikeAuthCookieName(name))
                    continue;

                cookies.Add($"{name}={value}");
            }
        }

        return cookies;
    }

    private static bool LooksLikeAuthCookieName(string cookieName)
    {
        var normalized = cookieName.Trim().ToLowerInvariant();
        if (normalized.Length == 0)
            return false;

        return normalized.Contains("auth", StringComparison.Ordinal) ||
               normalized.Contains("token", StringComparison.Ordinal) ||
               normalized.Contains("session", StringComparison.Ordinal) ||
               normalized.Contains("sess", StringComparison.Ordinal) ||
               normalized.Contains("sid", StringComparison.Ordinal) ||
               normalized.Equals("security", StringComparison.Ordinal) ||
               normalized.Contains("jwt", StringComparison.Ordinal) ||
               normalized.Contains("bearer", StringComparison.Ordinal) ||
               normalized.Contains("aspxauth", StringComparison.Ordinal) ||
               normalized.Contains("jsessionid", StringComparison.Ordinal) ||
               normalized.Contains("phpsessid", StringComparison.Ordinal) ||
               normalized.Contains("access", StringComparison.Ordinal) ||
               normalized.Contains("refresh", StringComparison.Ordinal);
    }

    private static void TryCollectSqlTargets(
        string pageUrl,
        IReadOnlyDictionary<string, string> parsedData,
        ICollection<SqlParameterTarget> targets)
    {
        if (parsedData.TryGetValue("queryParamsJson", out var queryParamsJson))
        {
            try
            {
                var names = JsonSerializer.Deserialize<List<string>>(queryParamsJson) ?? [];
                foreach (var name in names.Where(IsSqlQueryCandidateName))
                {
                    if (!Uri.TryCreate(pageUrl, UriKind.Absolute, out var pageUri))
                        continue;

                    targets.Add(new SqlParameterTarget(
                        PageUrl: pageUrl,
                        EndpointUrl: pageUri.AbsoluteUri,
                        HttpMethod: "GET",
                        ParameterName: name,
                        ParameterLocation: "query",
                        UrlTemplate: BuildUrlTemplateWithParameter(pageUri, name),
                        BodyTemplate: null));
                }
            }
            catch
            {
                // Ignore malformed query-parameter JSON from tool output.
            }
        }

        if (parsedData.TryGetValue("formsJson", out var formsJson))
        {
            try
            {
                var forms = JsonSerializer.Deserialize<List<FormInfo>>(formsJson, CaseInsensitiveJson) ?? [];
                foreach (var form in forms)
                {
                    if (form.IsLoginForm)
                        continue;

                    var endpoint = ResolveFormEndpoint(form.Action, pageUrl);
                    if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var endpointUri))
                        continue;

                    var method = NormalizeHttpMethod(form.Method);
                    var inputs = (form.Inputs ?? [])
                        .Where(i => !string.IsNullOrWhiteSpace(i.Name))
                        .ToList();

                    var candidates = inputs
                        .Where(i => IsSqlFormCandidate(i.Name, i.Type, i.IsHidden))
                        .Select(i => i.Name.Trim())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    if (candidates.Count == 0)
                        continue;

                    foreach (var parameterName in candidates)
                    {
                        if (method == "GET")
                        {
                            targets.Add(new SqlParameterTarget(
                                PageUrl: pageUrl,
                                EndpointUrl: endpointUri.AbsoluteUri,
                                HttpMethod: "GET",
                                ParameterName: parameterName,
                                ParameterLocation: "query",
                                UrlTemplate: BuildGetFormUrlTemplate(endpointUri, inputs, parameterName),
                                BodyTemplate: null));
                        }
                        else
                        {
                            targets.Add(new SqlParameterTarget(
                                PageUrl: pageUrl,
                                EndpointUrl: endpointUri.AbsoluteUri,
                                HttpMethod: method,
                                ParameterName: parameterName,
                                ParameterLocation: "form",
                                UrlTemplate: endpointUri.AbsoluteUri,
                                BodyTemplate: BuildFormBodyTemplate(inputs, parameterName)));
                        }
                    }
                }
            }
            catch
            {
                // Ignore malformed form JSON from tool output.
            }
        }
    }

    private static void TryCollectFileUploadTargets(
        string pageUrl,
        IReadOnlyDictionary<string, string> parsedData,
        ICollection<FileUploadTarget> targets)
    {
        if (!parsedData.TryGetValue("formsJson", out var formsJson))
            return;

        try
        {
            var forms = JsonSerializer.Deserialize<List<FormInfo>>(formsJson, CaseInsensitiveJson) ?? [];
            foreach (var form in forms)
            {
                var endpoint = ResolveFormEndpoint(form.Action, pageUrl);
                if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var endpointUri))
                    continue;
                endpointUri = StripFragment(endpointUri);

                var method = NormalizeHttpMethod(form.Method);
                if (method == "GET")
                    method = "POST";

                var inputs = (form.Inputs ?? [])
                    .Where(i => !string.IsNullOrWhiteSpace(i.Name))
                    .ToList();
                var inputNames = inputs.Select(i => i.Name).ToList();

                var fileInputs = inputs
                    .Where(i => IsFileInput(i.Type))
                    .Select(i => i.Name.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var candidateFieldNames = BuildRankedUploadFieldCandidates(inputNames);
                var fieldNameInferred = false;
                var fieldNameConfidence = "high";

                if (fileInputs.Count == 0 && LooksLikeUploadForm(endpointUri.AbsoluteUri, inputs.Select(i => i.Name), null))
                {
                    var inferred = InferLikelyUploadFieldName(endpointUri.AbsoluteUri, inputNames, null, out fieldNameConfidence);
                    if (!string.IsNullOrWhiteSpace(inferred))
                    {
                        fileInputs.Add(inferred);
                        fieldNameInferred = true;
                    }
                }

                if (fileInputs.Count == 0)
                    continue;

                var supportBodyTemplate = BuildUploadBodyTemplate(inputs);
                foreach (var fileInput in fileInputs)
                {
                    targets.Add(new FileUploadTarget(
                        PageUrl: pageUrl,
                        EndpointUrl: endpointUri.AbsoluteUri,
                        HttpMethod: method,
                        FileParameterName: fileInput,
                        BodyTemplate: supportBodyTemplate,
                        FieldNameInferred: fieldNameInferred,
                        FieldNameConfidence: fieldNameConfidence,
                        CandidateFieldNames: candidateFieldNames));
                }
            }
        }
        catch
        {
            // Ignore malformed form JSON from tool output.
        }
    }

    private static bool IsFileInput(string? type)
    {
        var normalized = (type ?? string.Empty).Trim().ToLowerInvariant();
        return normalized == "file";
    }

    private static bool LooksLikeUploadForm(
        string endpointUrl,
        IEnumerable<string> inputNames,
        string? enctype)
    {
        if (!string.IsNullOrWhiteSpace(enctype) &&
            enctype.Contains("multipart/form-data", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (endpointUrl.Contains("upload", StringComparison.OrdinalIgnoreCase) ||
            endpointUrl.Contains("file", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var name in inputNames)
        {
            if (string.IsNullOrWhiteSpace(name))
                continue;

            if (name.Contains("upload", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("file", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string InferLikelyUploadFieldName(
        string endpointUrl,
        IEnumerable<string> inputNames,
        string? enctype,
        out string confidence)
    {
        var candidates = BuildRankedUploadFieldCandidates(inputNames);
        if (candidates.Count > 0)
        {
            confidence = "medium";
            return candidates[0];
        }

        var highConfidence =
            (!string.IsNullOrWhiteSpace(enctype) &&
             enctype.Contains("multipart/form-data", StringComparison.OrdinalIgnoreCase)) ||
            endpointUrl.Contains("/upload", StringComparison.OrdinalIgnoreCase) ||
            endpointUrl.Contains("upload.php", StringComparison.OrdinalIgnoreCase);

        if (highConfidence)
        {
            confidence = "high";
            // Keep this default only when the form/endpoint strongly indicates upload behavior.
            return "uploaded";
        }

        confidence = "low";
        return string.Empty;
    }

    private static List<string> BuildRankedUploadFieldCandidates(IEnumerable<string> inputNames)
    {
        static bool Matches(string name, params string[] tokens) =>
            tokens.Any(t => name.Contains(t, StringComparison.OrdinalIgnoreCase));

        var names = inputNames
            .Where(n => !string.IsNullOrWhiteSpace(n))
            .Select(n => n.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var ranked = new List<string>();
        ranked.AddRange(names.Where(n => Matches(n, "upload", "uploaded")));
        ranked.AddRange(names.Where(n => Matches(n, "file", "filename")));
        ranked.AddRange(names.Where(n => Matches(n, "image", "photo", "avatar", "document", "attachment")));

        return ranked
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static Uri StripFragment(Uri uri)
    {
        if (string.IsNullOrEmpty(uri.Fragment))
            return uri;
        return new UriBuilder(uri) { Fragment = string.Empty }.Uri;
    }

    private static void TryCollectFileUploadTargetsFromHtml(
        string pageUrl,
        string html,
        ICollection<FileUploadTarget> targets)
    {
        if (string.IsNullOrWhiteSpace(pageUrl) || string.IsNullOrWhiteSpace(html))
            return;

        HtmlDocument doc;
        try
        {
            doc = new HtmlDocument();
            doc.LoadHtml(html);
        }
        catch
        {
            return;
        }

        foreach (var formNode in doc.DocumentNode.SelectNodes("//form") ?? Enumerable.Empty<HtmlNode>())
        {
            var action = formNode.GetAttributeValue("action", string.Empty).Trim();
            var endpoint = ResolveFormEndpoint(action, pageUrl);
            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var endpointUri))
                continue;
            endpointUri = StripFragment(endpointUri);

            var method = NormalizeHttpMethod(formNode.GetAttributeValue("method", "post"));
            if (method == "GET")
                method = "POST";

            var inputNodes = (formNode.SelectNodes(".//input") ?? Enumerable.Empty<HtmlNode>()).ToList();
            var inputNames = inputNodes
                .Select(n => (n.GetAttributeValue("name", string.Empty) ?? string.Empty).Trim())
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var formEnctype = (formNode.GetAttributeValue("enctype", string.Empty) ?? string.Empty).Trim();

            var fileInputs = inputNodes
                .Where(n => IsFileInput(n.GetAttributeValue("type", "text")))
                .Select(n => (n.GetAttributeValue("name", string.Empty) ?? string.Empty).Trim())
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var candidateFieldNames = BuildRankedUploadFieldCandidates(inputNames);
            var fieldNameInferred = false;
            var fieldNameConfidence = "high";

            if (fileInputs.Count == 0 && LooksLikeUploadForm(endpointUri.AbsoluteUri, inputNames, formEnctype))
            {
                var inferred = InferLikelyUploadFieldName(endpointUri.AbsoluteUri, inputNames, formEnctype, out fieldNameConfidence);
                if (!string.IsNullOrWhiteSpace(inferred))
                {
                    fileInputs.Add(inferred);
                    fieldNameInferred = true;
                }
            }

            if (fileInputs.Count == 0)
                continue;

            foreach (var fileInput in fileInputs)
            {
                targets.Add(new FileUploadTarget(
                    PageUrl: pageUrl,
                    EndpointUrl: endpointUri.AbsoluteUri,
                    HttpMethod: method,
                    FileParameterName: fileInput,
                    BodyTemplate: null,
                    FieldNameInferred: fieldNameInferred,
                    FieldNameConfidence: fieldNameConfidence,
                    CandidateFieldNames: candidateFieldNames));
            }
        }
    }

    private static string? BuildUploadBodyTemplate(IEnumerable<FormInput> inputs)
    {
        var parts = inputs
            .Where(ShouldIncludeInUploadTemplate)
            .GroupBy(i => i.Name.Trim(), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Select(input =>
            {
                var value = GetTemplateDefaultValue(input);
                return $"{Uri.EscapeDataString(input.Name)}={Uri.EscapeDataString(value)}";
            })
            .ToList();

        return parts.Count == 0 ? null : string.Join("&", parts);
    }

    private static bool ShouldIncludeInUploadTemplate(FormInput input)
    {
        if (string.IsNullOrWhiteSpace(input.Name))
            return false;

        var normalizedType = (input.Type ?? string.Empty).Trim().ToLowerInvariant();
        if (normalizedType is "file" or "password" or "reset")
            return false;

        return true;
    }

    private static List<SqlParameterTarget> DeduplicateSqlTargets(IEnumerable<SqlParameterTarget> targets)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var deduped = new List<SqlParameterTarget>();
        foreach (var t in targets)
        {
            var key = $"{t.EndpointUrl}|{t.HttpMethod}|{t.ParameterName}|{t.ParameterLocation}|{t.UrlTemplate}|{t.BodyTemplate}";
            if (!seen.Add(key))
                continue;
            deduped.Add(t);
        }
        return deduped
            .OrderBy(t => t.EndpointUrl, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.ParameterName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static List<FileUploadTarget> DeduplicateFileUploadTargets(IEnumerable<FileUploadTarget> targets)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var deduped = new List<FileUploadTarget>();
        foreach (var t in targets)
        {
            var key = $"{t.EndpointUrl}|{t.HttpMethod}|{t.FileParameterName}|{t.BodyTemplate}";
            if (!seen.Add(key))
                continue;
            deduped.Add(t);
        }

        return deduped
            .OrderBy(t => t.EndpointUrl, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.FileParameterName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string ResolveFormEndpoint(string action, string pageUrl)
    {
        if (string.IsNullOrWhiteSpace(action))
            return pageUrl;
        if (Uri.TryCreate(action, UriKind.Absolute, out var absolute))
            return absolute.AbsoluteUri;
        if (Uri.TryCreate(pageUrl, UriKind.Absolute, out var pageUri) &&
            Uri.TryCreate(pageUri, action, out var resolved))
            return resolved.AbsoluteUri;
        return pageUrl;
    }

    private static string NormalizeHttpMethod(string? rawMethod)
    {
        if (string.IsNullOrWhiteSpace(rawMethod))
            return "GET";

        var method = rawMethod.Trim().ToUpperInvariant();
        return method is "GET" or "POST" or "PUT" or "PATCH" or "DELETE" ? method : "GET";
    }

    private static string BuildUrlTemplateWithParameter(Uri endpointUri, string parameterName)
    {
        var query = endpointUri.Query;
        var pairs = new List<(string Name, string Value)>();
        if (!string.IsNullOrWhiteSpace(query))
        {
            var raw = query.StartsWith('?') ? query[1..] : query;
            foreach (var segment in raw.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = segment.Split('=', 2);
                var name = Uri.UnescapeDataString(parts[0]).Trim();
                if (string.IsNullOrWhiteSpace(name))
                    continue;
                var value = parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : string.Empty;
                pairs.Add((name, value));
            }
        }

        var replaced = false;
        for (var i = 0; i < pairs.Count; i++)
        {
            if (!pairs[i].Name.Equals(parameterName, StringComparison.OrdinalIgnoreCase))
                continue;
            pairs[i] = (pairs[i].Name, SqlInjectionPlaceholder);
            replaced = true;
        }

        if (!replaced)
            pairs.Add((parameterName, SqlInjectionPlaceholder));

        var rebuilt = string.Join("&", pairs.Select(p =>
            $"{Uri.EscapeDataString(p.Name)}={(p.Value.Equals(SqlInjectionPlaceholder, StringComparison.Ordinal) ? SqlInjectionPlaceholder : Uri.EscapeDataString(p.Value))}"));
        return new UriBuilder(endpointUri) { Query = rebuilt }.Uri.AbsoluteUri;
    }

    private static string BuildGetFormUrlTemplate(Uri endpointUri, IReadOnlyCollection<FormInput> inputs, string targetName)
    {
        var pairs = new List<(string Name, string Value)>();

        if (!string.IsNullOrWhiteSpace(endpointUri.Query))
        {
            var raw = endpointUri.Query.StartsWith('?') ? endpointUri.Query[1..] : endpointUri.Query;
            foreach (var segment in raw.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = segment.Split('=', 2);
                var name = Uri.UnescapeDataString(parts[0]).Trim();
                if (string.IsNullOrWhiteSpace(name))
                    continue;
                var value = parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : string.Empty;
                pairs.Add((name, value));
            }
        }

        var appendedSupportField = false;
        foreach (var input in inputs.Where(ShouldIncludeInRequestTemplate))
        {
            var name = input.Name.Trim();
            var value = name.Equals(targetName, StringComparison.OrdinalIgnoreCase)
                ? SqlInjectionPlaceholder
                : GetTemplateDefaultValue(input);

            var existingIndex = pairs.FindIndex(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (existingIndex >= 0)
            {
                if (pairs[existingIndex].Value.Equals(SqlInjectionPlaceholder, StringComparison.Ordinal))
                    continue;
                pairs[existingIndex] = (pairs[existingIndex].Name, value);
                appendedSupportField = true;
            }
            else
            {
                pairs.Add((name, value));
                appendedSupportField = true;
            }
        }

        if (!pairs.Any(p => p.Name.Equals(targetName, StringComparison.OrdinalIgnoreCase)))
            pairs.Add((targetName, SqlInjectionPlaceholder));

        if (!appendedSupportField)
            return BuildUrlTemplateWithParameter(endpointUri, targetName);

        var rebuilt = string.Join("&", pairs.Select(p =>
            $"{Uri.EscapeDataString(p.Name)}={(p.Value.Equals(SqlInjectionPlaceholder, StringComparison.Ordinal) ? SqlInjectionPlaceholder : Uri.EscapeDataString(p.Value))}"));
        return new UriBuilder(endpointUri) { Query = rebuilt }.Uri.AbsoluteUri;
    }

    private static string BuildFormBodyTemplate(IEnumerable<FormInput> inputs, string targetName)
    {
        var parts = inputs
            .Where(ShouldIncludeInRequestTemplate)
            .GroupBy(i => i.Name.Trim(), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Select(input =>
            {
                var value = input.Name.Equals(targetName, StringComparison.OrdinalIgnoreCase)
                    ? SqlInjectionPlaceholder
                    : GetTemplateDefaultValue(input);
                return $"{Uri.EscapeDataString(input.Name)}={(value.Equals(SqlInjectionPlaceholder, StringComparison.Ordinal) ? SqlInjectionPlaceholder : Uri.EscapeDataString(value))}";
            })
            .ToList();

        if (!parts.Any(p => p.StartsWith($"{Uri.EscapeDataString(targetName)}=", StringComparison.Ordinal)))
            parts.Add($"{Uri.EscapeDataString(targetName)}={SqlInjectionPlaceholder}");

        return string.Join("&", parts);
    }

    private static bool ShouldIncludeInRequestTemplate(FormInput input)
    {
        if (string.IsNullOrWhiteSpace(input.Name))
            return false;

        if (IsLikelyAntiCsrfField(input.Name))
            return false;

        var normalizedType = (input.Type ?? string.Empty).Trim().ToLowerInvariant();
        if (normalizedType is "password" or "file" or "reset")
            return false;

        return true;
    }

    private static bool IsLikelyAntiCsrfField(string name)
    {
        var n = name.Trim().ToLowerInvariant();
        return n.Contains("csrf", StringComparison.Ordinal) ||
               n.Contains("token", StringComparison.Ordinal);
    }

    private static string GetTemplateDefaultValue(FormInput input)
    {
        if (!string.IsNullOrWhiteSpace(input.Value))
            return input.Value.Trim();

        var normalizedType = (input.Type ?? string.Empty).Trim().ToLowerInvariant();
        if (normalizedType is "submit" or "button" or "image")
            return "Submit";

        return "1";
    }

    private static bool IsSqlQueryCandidateName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return false;
        var n = name.Trim();
        return !IsIgnoredSqlParameterName(n);
    }

    private static bool IsSqlFormCandidate(string? name, string? type, bool isHidden)
    {
        if (string.IsNullOrWhiteSpace(name))
            return false;
        if (isHidden)
            return false;

        var normalizedType = (type ?? string.Empty).Trim().ToLowerInvariant();
        if (normalizedType is "password" or "submit" or "button" or "checkbox" or "radio" or "file" or "image" or "reset")
            return false;

        return !IsIgnoredSqlParameterName(name.Trim());
    }

    private static bool IsIgnoredSqlParameterName(string name)
    {
        var n = name.Trim().ToLowerInvariant();
        return n is "username" or "password" or "login" or "submit" or "token" or "csrf" or "user_token";
    }

    private static void TryAppendJson(List<object> target, string json, string pageUrl)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in doc.RootElement.EnumerateArray())
                    target.Add(new { page = pageUrl, data = item.Clone() });
            }
        }
        catch { /* ignore malformed JSON from tool */ }
    }

    private sealed record HtmlCapture(string Url, string Html);
    private sealed record CapturedRequest(
        string Url,
        string Method,
        string? ContentType,
        string? Body,
        string HeadersText,
        IReadOnlyList<string> Cookies,
        string? ResponseContentType,
        string? ResponseBody);
    private sealed record NameValuePair(string Name, string Value);
    private sealed record MultipartField(string Name, string Value, bool IsFileField);

    private sealed record FormInfo(string Action, string Method, IReadOnlyList<FormInput>? Inputs, bool IsLoginForm);
    private sealed record FormInput(string Name, string Type, bool IsHidden, string Value);
    private sealed record HeaderArtifactCapture(string Url, string HeadersText);
    private sealed record SqlParameterTarget(
        string PageUrl,
        string EndpointUrl,
        string HttpMethod,
        string ParameterName,
        string ParameterLocation,
        string UrlTemplate,
        string? BodyTemplate);
    private sealed record FileUploadTarget(
        string PageUrl,
        string EndpointUrl,
        string HttpMethod,
        string FileParameterName,
        string? BodyTemplate,
        bool FieldNameInferred = false,
        string FieldNameConfidence = "high",
        List<string>? CandidateFieldNames = null);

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

    private static bool IsUrlSelected(string? url, IReadOnlySet<string> selectedPages)
    {
        var normalized = NormalizePageUrl(url);
        return !string.IsNullOrWhiteSpace(normalized) &&
               selectedPages.Contains(normalized);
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

    private static List<HtmlCapture> DeserializeCaptures(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<HtmlCapture>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }
}
