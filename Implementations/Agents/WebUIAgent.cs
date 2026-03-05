using System.Net;
using System.Text.Json;
using System.IO;
using RTFMv2.Agents.Agents;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;

namespace RTFMv2.Agents.Implementations.Agents;

/// <summary>
/// WebUIAgent handles all interactions with traditional web applications (HTML/JS/CSS).
/// It covers the full interaction lifecycle: login, crawl, form enumeration.
///
/// Planning logic:
/// - Subdomain-only request      -> SubdomainEnumerationTask only
/// - URL + credentials present → LoginTask → WebCrawlTask (authenticated crawl)
/// - URL only (no credentials)  → WebCrawlTask alone (unauthenticated crawl)
/// - No URL                     → nothing planned; warns and returns empty
///
/// Cookie threading: LoginTask's captured cookies are stored in AgentContext and
/// automatically injected into the crawl tools by WebCrawlTask.
/// </summary>
public sealed class WebUIAgent : AgentBase
{
    private const string XssOnlyInputKey              = "xss_only";
    private const string SqliOnlyInputKey             = "sqli_only";
    private const string LfiOnlyInputKey              = "lfi_only";
    private const string FuzzOnlyInputKey             = "fuzz_only";
    private const string UploadOnlyInputKey           = "upload_only";
    private const string ScannerRequestedInputKey     = "scanner_requested";
    private const string ScannerOnlyInputKey          = "scanner_only";
    private const string ForceSqliInputKey            = "force_sqli";
    private const string ForceXssInputKey             = "force_xss";
    private const string ForceLfiInputKey             = "force_lfi";
    private const string ForceFuzzInputKey            = "force_fuzz";
    private const string ForceUploadInputKey          = "force_upload";
    private const string ForceScannerInputKey         = "force_scanner";
    private const string ForceSubdomainsInputKey      = "force_subdomains";
    private const string ExcludeSqliInputKey          = "exclude_sqli";
    private const string ExcludeXssInputKey           = "exclude_xss";
    private const string ExcludeLfiInputKey           = "exclude_lfi";
    private const string ExcludeFuzzInputKey          = "exclude_fuzz";
    private const string ExcludeUploadInputKey        = "exclude_upload";
    private const string ExcludeScannerInputKey       = "exclude_scanner";
    private const string ExcludeSubdomainsInputKey    = "exclude_subdomains";
    private const string CredentialsJsonInputKey      = "credentials_json";
    private const string CaptureOnlyInputKey          = "capture_only_mode";
    private const string CapturedRequestsJsonlInputKey = "captured_requests_jsonl";
    private const string SelectedTestPagesInputKey    = "selected_test_pages_json";
    private const string LoginTaskId                  = "login-task";
    private const string WebCrawlTaskId               = "web-crawl-task";
    private const string DetectOsTaskId               = "detect-os-task";
    private const string ClientSideInvestigatorTaskId = "client-side-investigator-task";
    private const string SqlInjectionTaskId           = "sql-injection-task";
    private const string LfiTaskId                    = "lfi-task";
    private const string XssTaskId                    = "xss-task";
    private const string ParameterFuzzingTaskId       = "parameter-fuzzing-task";
    private const string FileUploadTaskId             = "file-upload-task";
    private const string ScannerTaskId                = "scanner-task";
    private const string SubdomainEnumerationTaskId   = "subdomain-enumeration-task";
    private const string HeaderArtifactsContextKey    = "header_artifacts_json";
    private const string DetectedOsContextKey         = "detected_os";
    private const string DetectedWebServerContextKey  = "detected_web_server";
    private const int MinHeaderArtifactsForOsDetection = 2;

    public WebUIAgent(AuditLogger logger, TaskRegistry taskRegistry)
        : base(logger, taskRegistry) { }

    public override AgentMetadata Metadata => new(
        AgentId: "web-ui-agent",
        Name: "Web UI Agent",
        Description: "Handles all traditional web application interactions: login, authenticated crawl, " +
                     "directory enumeration, and link discovery. Use for HTML/JS/CSS web applications.",
        Domain: "web UI login authentication browser crawl enumerate discover recon reconnaissance pages urls directories subdomain dns enumeration file upload multipart lfi local file inclusion path traversal",
        SupportedTaskIds: [LoginTaskId, WebCrawlTaskId, DetectOsTaskId, ClientSideInvestigatorTaskId, SqlInjectionTaskId, LfiTaskId, XssTaskId, ParameterFuzzingTaskId, FileUploadTaskId, ScannerTaskId, SubdomainEnumerationTaskId],
        RequiredInputs: [],
        ProvidedOutputs: ["AuthCookies", "PostLoginUrl", "PostLoginHtml", "discovered_urls_json", "crawl_complete",
                          "detected_os", "detected_os_confidence", "detected_web_server", "detected_web_server_confidence", "os_web_fingerprint_json",
                          "client_side_findings_json", "js_dependencies_json", "login_page_candidates",
                          "sql_parameter_targets_json", "sql_injection_findings_json", "lfi_findings_json", "xss_findings_json", "parameter_fuzzing_findings_json",
                          "file_upload_targets_json", "file_upload_findings_json",
                          "scanner_nuclei_findings_json", "scanner_zap_findings_json", "scanner_findings_json",
                          "discovered_subdomains_json", "subdomain_target_domain", "subdomain_count"],
        MaxImpact: ImpactLevel.ActiveLow);

    /// <summary>
    /// Plans tasks based on available inputs.
    /// URL + credentials  → LoginTask then WebCrawlTask.
    /// URL only           → WebCrawlTask only.
    /// Focused attack mode (XSS/SQLi/Fuzz only)
    ///                    → LoginTask (optional) + WebCrawlTask, and later only selected attack task(s).
    /// </summary>
    protected override IReadOnlyList<(string TaskId, IReadOnlyDictionary<string, string> Inputs)> PlanTasks(
        AgentRunRequest request,
        AgentContext context)
    {
        var hasUrl = request.Inputs.TryGetValue("url", out var url) && !string.IsNullOrWhiteSpace(url);
        var hasDomain = request.Inputs.TryGetValue("domain", out var domain) && !string.IsNullOrWhiteSpace(domain);
        var attackSelection = ResolveAttackTaskSelection(request);
        var scannerExcluded = IsScannerExcluded(request);
        var subdomainsExcluded = IsSubdomainsExcluded(request);
        var scannerForced = IsScannerForced(request);
        var subdomainsForced = IsSubdomainsForced(request);
        var scannerOnly = !scannerExcluded && IsScannerOnlyRequest(request);
        var scannerRequested = !scannerExcluded && (scannerForced || IsScannerRequested(request) || scannerOnly);
        var hasFocusedAttackMode = attackSelection.IsFocusedMode || scannerOnly;
        var hasCapturedRequests = request.Inputs.TryGetValue(CapturedRequestsJsonlInputKey, out var capturedRequestsPath) &&
                                  !string.IsNullOrWhiteSpace(capturedRequestsPath) &&
                                  File.Exists(capturedRequestsPath);
        var captureOnlyMode = IsCaptureOnlyRequest(request) && hasCapturedRequests;
        var credentials = ExtractCredentials(request.Inputs);
        var wantsSubdomainIntent = WantsSubdomainEnumeration(request.Prompt);
        var wantsSubdomains = !subdomainsExcluded &&
                              !hasFocusedAttackMode &&
                              (subdomainsForced || wantsSubdomainIntent || (hasDomain && !hasUrl));
        var wantsOnlySubdomains = !subdomainsExcluded &&
                                  !hasFocusedAttackMode &&
                                  WantsOnlySubdomainEnumeration(request.Prompt);

        var plan = new List<(string, IReadOnlyDictionary<string, string>)>();

        if (captureOnlyMode)
        {
            Logger.Info(
                $"WebUIAgent: capture-only mode detected (source={capturedRequestsPath}). Planning investigation from captured requests.",
                request.CorrelationIds);

            if (scannerRequested)
            {
                var scannerTargets = ResolveScannerTargets(request, hasUrl ? url : null);
                if (scannerTargets.Count == 0)
                {
                    Logger.Warning(
                        "WebUIAgent: scanner requested in capture-only mode, but no scan targets were provided (url/selected_test_pages_json) — skipping ScannerTask.",
                        request.CorrelationIds);
                }
                else
                {
                    Logger.Info(
                        $"WebUIAgent: scanner requested in capture-only mode — queuing ScannerTask for {scannerTargets.Count} target(s) from capture selection.",
                        request.CorrelationIds);

                    foreach (var target in scannerTargets)
                    {
                        var scannerInputs = new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)
                        {
                            ["url"] = target
                        };
                        plan.Add((ScannerTaskId, scannerInputs));
                    }
                }
            }

            if (!scannerOnly)
            {
                plan.Add((ClientSideInvestigatorTaskId,
                    new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
            }

            if (plan.Count > 0)
                return plan;
        }

        if (hasFocusedAttackMode)
        {
            var selectedModes = new List<string>();
            if (attackSelection.IncludeXss) selectedModes.Add("XSS");
            if (attackSelection.IncludeSqli) selectedModes.Add("SQLi");
            if (attackSelection.IncludeLfi) selectedModes.Add("LFI");
            if (attackSelection.IncludeFuzz) selectedModes.Add("Fuzz");
            if (attackSelection.IncludeUpload) selectedModes.Add("Upload");
            if (scannerRequested) selectedModes.Add("Scanner");

            Logger.Info(
                $"WebUIAgent: focused attack mode detected ({string.Join(", ", selectedModes)}). " +
                "Planning reduced workflow: login (if creds), crawl, investigate, selected attack task(s).",
                request.CorrelationIds);
        }

        if (wantsSubdomains && (hasDomain || hasUrl))
        {
            var subdomainInputs = new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase);
            if (!hasDomain && hasUrl && TryExtractDomainFromUrl(url!, out var extractedDomain))
            {
                subdomainInputs["domain"] = extractedDomain;
            }

            if (subdomainInputs.TryGetValue("domain", out var resolvedDomain) && !string.IsNullOrWhiteSpace(resolvedDomain))
            {
                Logger.Info($"WebUIAgent: subdomain enumeration requested — planning SubdomainEnumerationTask for {resolvedDomain}.",
                    request.CorrelationIds);
                plan.Add((SubdomainEnumerationTaskId, subdomainInputs));
            }
            else
            {
                Logger.Warning("WebUIAgent: subdomain enumeration requested but no valid domain could be resolved.", request.CorrelationIds);
            }
        }

        if (wantsOnlySubdomains)
        {
            if (plan.Count > 0)
            {
                Logger.Info("WebUIAgent: subdomain-only request detected - skipping login/crawl tasks.",
                    request.CorrelationIds);
                return plan;
            }

            Logger.Warning("WebUIAgent: subdomain-only request detected but no resolvable domain or url was provided.",
                request.CorrelationIds);
            return [];
        }

        if (!hasUrl)
        {
            if (plan.Count > 0)
                return plan;

            Logger.Warning("WebUIAgent: 'url' input is missing — cannot plan crawl/login tasks.", request.CorrelationIds);
            return [];
        }

        var inputs = new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase);

        if (credentials.Count > 0)
        {
            Logger.Info($"WebUIAgent: {credentials.Count} credential set(s) present — planning LoginTask attempts + WebCrawlTask for {url}", request.CorrelationIds);
            foreach (var credential in credentials)
            {
                plan.Add((LoginTaskId, BuildLoginInputs(request.Inputs, url!, credential)));
            }
        }
        else
        {
            Logger.Info($"WebUIAgent: no credentials — planning unauthenticated WebCrawlTask for {url}", request.CorrelationIds);
        }

        plan.Add((WebCrawlTaskId, inputs));
        return plan;
    }

    /// <summary>
    /// Always continue after any task — the crawl proceeds even if login failed,
    /// falling back to an unauthenticated scan.
    /// </summary>
    protected override bool ShouldContinueAfterTask(TaskRunResult lastResult, IReadOnlyList<TaskRunResult> allResults) =>
        true;

    /// <summary>
    /// Dynamically enqueues tasks based on what each completed task discovered:
    /// - After WebCrawlTask:              queue ClientSideInvestigatorTask if HTML was captured
    /// - After ClientSideInvestigatorTask: queue LoginTask(s) for any discovered login pages
    ///                                     (when creds are available)
    /// </summary>
    protected override IReadOnlyList<(string TaskId, IReadOnlyDictionary<string, string> Inputs)>
        AppendTasksAfter(TaskRunResult lastResult, AgentRunRequest request, AgentContext currentContext)
    {
        // After crawl:
        // - queue ScannerTask when scanner trigger is present
        // - queue investigator when HTML artifacts are available (unless scanner-only mode)
        if (lastResult.TaskId.Equals(WebCrawlTaskId, StringComparison.OrdinalIgnoreCase))
        {
            var additions = new List<(string TaskId, IReadOnlyDictionary<string, string> Inputs)>();
            var scannerExcluded = IsScannerExcluded(request);
            var scannerForced = IsScannerForced(request);
            var scannerOnly = !scannerExcluded && IsScannerOnlyRequest(request);
            var scannerRequested = !scannerExcluded && (scannerForced || IsScannerRequested(request) || scannerOnly);
            var headerArtifactCount = CountHeaderArtifacts(currentContext.Get(HeaderArtifactsContextKey));

            if (!HasDetectedPlatformFingerprint(currentContext))
            {
                if (headerArtifactCount >= MinHeaderArtifactsForOsDetection)
                {
                    Logger.Info(
                        $"WebUIAgent: OS/web-server not detected yet — queuing DetectOsTask ({headerArtifactCount} header artifact(s)).",
                        request.CorrelationIds);
                    additions.Add((DetectOsTaskId,
                        new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
                }
                else
                {
                    Logger.Info(
                        $"WebUIAgent: skipping DetectOsTask — need at least {MinHeaderArtifactsForOsDetection} header artifacts, found {headerArtifactCount}.",
                        request.CorrelationIds);
                }
            }

            if (scannerRequested)
            {
                Logger.Info("WebUIAgent: scanner trigger detected — queuing ScannerTask after crawl.",
                    request.CorrelationIds);
                additions.Add((ScannerTaskId,
                    new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
            }

            if (!scannerOnly && !string.IsNullOrEmpty(currentContext.Get("html_artifacts_json")))
            {
                Logger.Info("WebUIAgent: HTML artifacts captured — queuing client-side investigation.",
                    request.CorrelationIds);
                additions.Add((ClientSideInvestigatorTaskId,
                    new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
            }

            if (additions.Count > 0)
                return additions;
        }

        // After investigator:
        // - queue LoginTask for discovered login pages when credentials exist
        // - queue SQLi + XSS + parameter-fuzzing tasks when parameter targets are present
        if (lastResult.TaskId.Equals(ClientSideInvestigatorTaskId, StringComparison.OrdinalIgnoreCase))
        {
            if (IsScannerOnlyRequest(request))
            {
                Logger.Info("WebUIAgent: scanner-only mode active — skipping investigator attack-task chaining.",
                    request.CorrelationIds);
                return [];
            }

            var candidates = currentContext.Get("login_page_candidates");
            var sqlTargets = currentContext.Get("sql_parameter_targets_json");
            var uploadTargets = currentContext.Get("file_upload_targets_json");
            var authSessionLikelyStale = IsTruthy(currentContext.Get("auth_session_likely_stale") ?? string.Empty);
            var credentials = ExtractCredentials(request.Inputs);
            var hasCredentials = credentials.Count > 0;
            var attackSelection = ResolveAttackTaskSelection(request);

            var additions = new List<(string, IReadOnlyDictionary<string, string>)>();
            var headerArtifactCount = CountHeaderArtifacts(currentContext.Get(HeaderArtifactsContextKey));

            if (!HasDetectedPlatformFingerprint(currentContext) &&
                headerArtifactCount >= MinHeaderArtifactsForOsDetection)
            {
                Logger.Info(
                    $"WebUIAgent: running DetectOsTask after investigator ({headerArtifactCount} header artifact(s)).",
                    request.CorrelationIds);
                additions.Add((DetectOsTaskId,
                    new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
            }

            var hasAuthenticatedContext = currentContext.IsAuthenticated || currentContext.AuthCookies.Count > 0;

            if (!string.IsNullOrEmpty(candidates) && hasAuthenticatedContext)
            {
                Logger.Info(
                    "WebUIAgent: login forms discovered but authenticated context already exists (auth cookies/token) — skipping LoginTask enqueue.",
                    request.CorrelationIds);
            }
            else if (!string.IsNullOrEmpty(candidates) && hasCredentials)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var rawCandidate in candidates.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var candidateUrl = rawCandidate.Trim();
                    if (candidateUrl.Length == 0)
                        continue;

                    // Normalize fragments like '/page/#' to '/page/' so LoginTask targets a concrete page.
                    if (Uri.TryCreate(candidateUrl, UriKind.Absolute, out var candidateUri) &&
                        !string.IsNullOrEmpty(candidateUri.Fragment))
                    {
                        candidateUrl = new UriBuilder(candidateUri) { Fragment = string.Empty }.Uri.AbsoluteUri;
                    }

                    foreach (var credential in credentials)
                    {
                        var key = $"{candidateUrl}|{credential.Username}|{credential.Password}";
                        if (!seen.Add(key))
                            continue;

                        Logger.Info($"WebUIAgent: login form found at '{candidateUrl}' — queuing LoginTask for account '{credential.Username}'.",
                            request.CorrelationIds);
                        additions.Add((LoginTaskId, BuildLoginInputs(request.Inputs, candidateUrl, credential)));
                    }
                }
            }

            if (!string.IsNullOrEmpty(candidates) && !hasCredentials)
            {
                Logger.Info("WebUIAgent: login forms discovered but no credentials were provided; skipping LoginTask enqueue.",
                    request.CorrelationIds);
            }

            var hasSqlTargets = !string.IsNullOrWhiteSpace(sqlTargets) && !string.Equals(sqlTargets, "[]", StringComparison.Ordinal);
            var hasUploadTargets = !string.IsNullOrWhiteSpace(uploadTargets) && !string.Equals(uploadTargets, "[]", StringComparison.Ordinal);
            Logger.Info(
                $"WebUIAgent: post-investigator task selection => sqlTargets={hasSqlTargets}, uploadTargets={hasUploadTargets}, includeSqli={attackSelection.IncludeSqli}, includeLfi={attackSelection.IncludeLfi}, includeXss={attackSelection.IncludeXss}, includeFuzz={attackSelection.IncludeFuzz}, includeUpload={attackSelection.IncludeUpload}, focusedMode={attackSelection.IsFocusedMode}.",
                request.CorrelationIds);

            if (attackSelection.IncludeUpload && !hasUploadTargets)
            {
                Logger.Warning(
                    "WebUIAgent: upload testing is enabled but no file upload targets were discovered in investigator context (file_upload_targets_json is empty).",
                    request.CorrelationIds);
            }

            var shouldRunAttackTasks =
                (hasSqlTargets && (attackSelection.IncludeSqli || attackSelection.IncludeLfi || attackSelection.IncludeXss || attackSelection.IncludeFuzz)) ||
                (hasUploadTargets && attackSelection.IncludeUpload);

            if (shouldRunAttackTasks &&
                hasCredentials &&
                (!hasAuthenticatedContext || authSessionLikelyStale) &&
                !additions.Any(a => a.Item1.Equals(LoginTaskId, StringComparison.OrdinalIgnoreCase)))
            {
                var refreshLoginUrl = ResolveLoginRefreshUrl(candidates, request.Inputs);
                if (!string.IsNullOrWhiteSpace(refreshLoginUrl))
                {
                    var reason = !hasAuthenticatedContext
                        ? "without authenticated context"
                        : "after stale-session signal from investigation";
                    Logger.Info(
                        $"WebUIAgent: attack tasks planned {reason} — queuing login at '{refreshLoginUrl}'.",
                        request.CorrelationIds);

                    foreach (var credential in credentials)
                        additions.Add((LoginTaskId, BuildLoginInputs(request.Inputs, refreshLoginUrl, credential)));
                }
            }

            if (hasSqlTargets)
            {
                if (attackSelection.IsFocusedMode)
                {
                    Logger.Info("WebUIAgent: focused attack mode active — queuing selected task(s) only.",
                        request.CorrelationIds);
                }

                if (attackSelection.IncludeSqli)
                {
                    Logger.Info("WebUIAgent: SQL parameter targets discovered — queuing SqlInjectionTask.",
                        request.CorrelationIds);
                    additions.Add((SqlInjectionTaskId,
                        new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
                }

                if (attackSelection.IncludeLfi)
                {
                    Logger.Info("WebUIAgent: SQL parameter targets discovered — queuing LfiTask.",
                        request.CorrelationIds);
                    additions.Add((LfiTaskId,
                        new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
                }

                if (attackSelection.IncludeXss)
                {
                    Logger.Info("WebUIAgent: SQL parameter targets discovered — queuing XssTask.",
                        request.CorrelationIds);
                    additions.Add((XssTaskId,
                        new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
                }

                if (attackSelection.IncludeFuzz)
                {
                    Logger.Info("WebUIAgent: SQL parameter targets discovered — queuing ParameterFuzzingTask.",
                        request.CorrelationIds);
                    additions.Add((ParameterFuzzingTaskId,
                        new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
                }
            }

            if (hasUploadTargets && attackSelection.IncludeUpload)
            {
                if (attackSelection.IsFocusedMode && !hasSqlTargets)
                {
                    Logger.Info("WebUIAgent: focused attack mode active — queuing selected task(s) only.",
                        request.CorrelationIds);
                }

                Logger.Info("WebUIAgent: upload parameter targets discovered — queuing FileUploadTask.",
                    request.CorrelationIds);
                additions.Add((FileUploadTaskId,
                    new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)));
            }

            if (additions.Count > 0)
                return additions;
        }

        return [];
    }

    /// <summary>
    /// Override to add web-UI-specific validation.
    /// When login was attempted, confirm auth cookies were actually captured.
    /// When only a crawl was planned, base validation applies.
    /// </summary>
    protected override AgentRunResult BuildAgentResult(
        AgentRunRequest request,
        IReadOnlyList<TaskRunResult> taskResults,
        IReadOnlyList<ContextPatch> allPatches,
        CorrelationIds ids,
        DateTimeOffset startedAt)
    {
        var baseResult = base.BuildAgentResult(request, taskResults, allPatches, ids, startedAt);

        // Only apply the auth-cookie double-validation when a login was actually attempted
        var loginWasPlanned = taskResults.Any(r => r.TaskId.Equals(LoginTaskId, StringComparison.OrdinalIgnoreCase));
        if (!loginWasPlanned)
        {
            return baseResult;
        }

        var correctedSummary = baseResult.Summary;

        var authCookiePatch = allPatches.FirstOrDefault(p =>
            p.Key.Equals("auth_cookies", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(p.Value));

        // If login ran but produced no cookies, downgrade the login-task result to Partial
        var loginResult = taskResults.FirstOrDefault(r => r.TaskId.Equals(LoginTaskId, StringComparison.OrdinalIgnoreCase));
        if (loginResult is not null && GetLoginAuthVerificationResult(loginResult) == "failed")
        {
            Logger.Warning(
                "WebUIAgent double-validation: login task completed but strict auth verification reported failure.",
                ids);
            correctedSummary = correctedSummary with
            {
                FinalDecision = correctedSummary.FinalDecision +
                                " Note: login completed but strict auth verification failed."
            };
        }

        if (loginResult?.IsSuccess == true && authCookiePatch is null)
        {
            Logger.Warning(
                "WebUIAgent double-validation: login task reported success but no auth cookies captured. " +
                "Crawl results are unauthenticated.",
                ids);

            correctedSummary = correctedSummary with
            {
                FinalDecision = correctedSummary.FinalDecision +
                                " Note: login reported success but no auth cookies were captured — crawl ran unauthenticated."
            };
        }

        var authDriftCount = CountAuthRedirectSignals(taskResults);
        if (loginResult?.IsSuccess == true && authDriftCount >= 2)
        {
            Logger.Warning(
                $"WebUIAgent double-validation: detected {authDriftCount} downstream auth-redirect/login signals after login success.",
                ids);
            correctedSummary = correctedSummary with
            {
                FinalDecision = correctedSummary.FinalDecision +
                                " Note: login reported success but downstream auth verification failed (repeated login redirects observed)."
            };
        }

        return correctedSummary == baseResult.Summary
            ? baseResult
            : baseResult with { Summary = correctedSummary };
    }

    private static string GetLoginAuthVerificationResult(TaskRunResult loginTaskResult)
    {
        var run = loginTaskResult.EvidenceRecord.ToolRuns
            .FirstOrDefault(r => r.ToolId.Equals("selenium-login-tool", StringComparison.OrdinalIgnoreCase));
        if (run?.ParsedData?.TryGetValue("authVerificationResult", out var value) != true)
            return string.Empty;
        return value ?? string.Empty;
    }

    private static int CountAuthRedirectSignals(IReadOnlyList<TaskRunResult> taskResults)
    {
        var signalCount = 0;
        foreach (var taskResult in taskResults)
        {
            foreach (var toolRun in taskResult.EvidenceRecord.ToolRuns)
            {
                if (toolRun.ToolId.Equals("selenium-login-tool", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (ContainsAuthRedirectSignal(toolRun.RawOutput))
                    signalCount++;

                foreach (var artifact in toolRun.Evidence)
                {
                    if (artifact.Type is not (ArtifactType.Command or ArtifactType.RawLog))
                        continue;
                    if (!string.IsNullOrWhiteSpace(artifact.InlineData) &&
                        ContainsAuthRedirectSignal(artifact.InlineData))
                    {
                        signalCount++;
                    }
                }
            }
        }

        return signalCount;
    }

    private static bool ContainsAuthRedirectSignal(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;

        var lower = text.ToLowerInvariant();
        return lower.Contains("/login", StringComparison.Ordinal) ||
               lower.Contains("login.aspx", StringComparison.Ordinal) ||
               lower.Contains("returnurl=", StringComparison.Ordinal) ||
               lower.Contains("object moved to", StringComparison.Ordinal) ||
               lower.Contains("type=\"password\"", StringComparison.Ordinal) ||
               lower.Contains("type='password'", StringComparison.Ordinal);
    }

    /// <summary>Suggests next actions based on the overall outcome.</summary>
    protected override IReadOnlyList<string> BuildNextActions(
        IReadOnlyList<TaskRunResult> taskResults,
        AgentRunStatus status)
    {
        if (status is AgentRunStatus.Succeeded or AgentRunStatus.Partial)
        {
            return
            [
                "Run parameter investigation on discovered endpoints.",
                "Test for XSS and injection on discovered form inputs.",
                "Test for Local File Inclusion (LFI) and path traversal on discovered parameters.",
                "Test for authorization vulnerabilities (IDOR, privilege escalation) on authenticated pages.",
                "Run directory brute-force with an extended wordlist on interesting paths."
            ];
        }

        return
        [
            "Verify the target URL is correct and reachable.",
            "Confirm credentials are valid (try manual login).",
            "Check if GeckoDriver is installed and accessible on PATH.",
            "Check that gobuster and dirb are installed (via WSL kali-linux on Windows)."
        ];
    }

    private static bool WantsSubdomainEnumeration(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("subdomain", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("subdomains", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("subfinder", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("sublist3r", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("dns enumeration", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlySubdomainEnumeration(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("only find subdomains", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only subdomains", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("subdomains only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("just subdomains", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only do subdomain", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("do not crawl", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("don't crawl", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("without crawl", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsXssOnlyRequest(AgentRunRequest request)
    {
        if (request.Inputs.TryGetValue(XssOnlyInputKey, out var xssOnlyInput) && IsTruthy(xssOnlyInput))
            return true;

        return WantsOnlyXssTesting(request.Prompt);
    }

    private static bool IsSqliOnlyRequest(AgentRunRequest request)
    {
        if (request.Inputs.TryGetValue(SqliOnlyInputKey, out var sqliOnlyInput) && IsTruthy(sqliOnlyInput))
            return true;

        return WantsOnlySqliTesting(request.Prompt);
    }

    private static bool IsLfiOnlyRequest(AgentRunRequest request)
    {
        if (request.Inputs.TryGetValue(LfiOnlyInputKey, out var lfiOnlyInput) && IsTruthy(lfiOnlyInput))
            return true;

        return WantsOnlyLfiTesting(request.Prompt);
    }

    private static bool IsFuzzOnlyRequest(AgentRunRequest request)
    {
        if (request.Inputs.TryGetValue(FuzzOnlyInputKey, out var fuzzOnlyInput) && IsTruthy(fuzzOnlyInput))
            return true;

        return WantsOnlyFuzzTesting(request.Prompt);
    }

    private static bool IsUploadOnlyRequest(AgentRunRequest request)
    {
        if (request.Inputs.TryGetValue(UploadOnlyInputKey, out var uploadOnlyInput) && IsTruthy(uploadOnlyInput))
            return true;

        return WantsOnlyUploadTesting(request.Prompt);
    }

    private static bool WantsOnlyXssTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("xss only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only xss", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for xss only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test xss", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test for xss", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("xss scan only", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlySqliTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("sqli only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("sql injection only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only sqli", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only sql injection", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for sql injection only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test sql injection", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("sqlmap only", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlyLfiTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("lfi only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only lfi", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test lfi", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for lfi only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("local file inclusion only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only local file inclusion", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("path traversal only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only path traversal", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlyFuzzTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("fuzz only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only fuzz", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("parameter fuzz only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("parameter fuzzing only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only parameter fuzzing", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test parameter fuzzing only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for parameter fuzzing only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("wfuzz only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("ffuf only", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlyUploadTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("file upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only upload", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only file upload", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test file upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for file upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test file upload", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsScannerRequested(AgentRunRequest request)
    {
        if (IsScannerExcluded(request))
            return false;

        if (request.Inputs.TryGetValue(ScannerRequestedInputKey, out var scannerRequestedInput) && IsTruthy(scannerRequestedInput))
            return true;
        if (request.Inputs.TryGetValue(ScannerOnlyInputKey, out var scannerOnlyInput) && IsTruthy(scannerOnlyInput))
            return true;

        return WantsScannerRequested(request.Prompt);
    }

    private static bool IsCaptureOnlyRequest(AgentRunRequest request)
    {
        if (request.Inputs.TryGetValue(CaptureOnlyInputKey, out var captureOnlyInput) && IsTruthy(captureOnlyInput))
            return true;

        return WantsCaptureOnlyMode(request.Prompt);
    }

    private static bool IsScannerOnlyRequest(AgentRunRequest request)
    {
        if (IsScannerExcluded(request))
            return false;

        if (request.Inputs.TryGetValue(ScannerOnlyInputKey, out var scannerOnlyInput) && IsTruthy(scannerOnlyInput))
            return true;

        return WantsScannerOnly(request.Prompt);
    }

    private static bool WantsScannerRequested(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("scanner", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("scan with nuclei", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("nuclei scan", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("zap scan", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("vulnerability scan", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("run nuclei", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("run zap", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsScannerOnly(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("scanner only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only scanner", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only nuclei", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("nuclei only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only zap", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("zap only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only run scanner", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsCaptureOnlyMode(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("capture only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("captured requests only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("from captured requests", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("use capture data only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("manual capture only", StringComparison.OrdinalIgnoreCase);
    }

    private static AttackTaskSelection ResolveAttackTaskSelection(AgentRunRequest request)
    {
        var forceSqli = IsSqliForced(request);
        var forceLfi = IsLfiForced(request);
        var forceXss = IsXssForced(request);
        var forceFuzz = IsFuzzForced(request);
        var forceUpload = IsUploadForced(request);

        var focusedXss = IsXssOnlyRequest(request);
        var focusedSqli = IsSqliOnlyRequest(request);
        var focusedLfi = IsLfiOnlyRequest(request);
        var focusedFuzz = IsFuzzOnlyRequest(request);
        var focusedUpload = IsUploadOnlyRequest(request);
        var promptFocusedMode = focusedXss || focusedSqli || focusedLfi || focusedFuzz || focusedUpload;
        var forcedMode = forceSqli || forceLfi || forceXss || forceFuzz || forceUpload;
        var isFocusedMode = promptFocusedMode || forcedMode;

        bool includeSqli;
        bool includeLfi;
        bool includeXss;
        bool includeFuzz;
        bool includeUpload;

        if (forcedMode)
        {
            // Explicit UI task mode selection acts as a trigger.
            includeSqli = forceSqli;
            includeLfi = forceLfi;
            includeXss = forceXss;
            includeFuzz = forceFuzz;
            includeUpload = forceUpload;
        }
        else if (!isFocusedMode)
        {
            // Default mode: run all post-investigation attack tasks.
            includeSqli = true;
            includeLfi = true;
            includeXss = true;
            includeFuzz = true;
            includeUpload = true;
        }
        else
        {
            // Focused mode: run only explicitly requested task(s).
            includeSqli = focusedSqli;
            includeLfi = focusedLfi;
            includeXss = focusedXss;
            includeFuzz = focusedFuzz;
            includeUpload = focusedUpload;
        }

        if (IsSqliExcluded(request))
            includeSqli = false;
        if (IsLfiExcluded(request))
            includeLfi = false;
        if (IsXssExcluded(request))
            includeXss = false;
        if (IsFuzzExcluded(request))
            includeFuzz = false;
        if (IsUploadExcluded(request))
            includeUpload = false;

        return new AttackTaskSelection(includeSqli, includeLfi, includeXss, includeFuzz, includeUpload, isFocusedMode);
    }

    private static bool IsSqliForced(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ForceSqliInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsXssForced(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ForceXssInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsLfiForced(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ForceLfiInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsFuzzForced(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ForceFuzzInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsUploadForced(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ForceUploadInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsScannerForced(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ForceScannerInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsSubdomainsForced(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ForceSubdomainsInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsSqliExcluded(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ExcludeSqliInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsXssExcluded(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ExcludeXssInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsLfiExcluded(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ExcludeLfiInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsFuzzExcluded(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ExcludeFuzzInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsUploadExcluded(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ExcludeUploadInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsScannerExcluded(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ExcludeScannerInputKey, out var raw) && IsTruthy(raw);
    }

    private static bool IsSubdomainsExcluded(AgentRunRequest request)
    {
        return request.Inputs.TryGetValue(ExcludeSubdomainsInputKey, out var raw) && IsTruthy(raw);
    }

    private static IReadOnlyList<LoginCredential> ExtractCredentials(IReadOnlyDictionary<string, string> inputs)
    {
        var credentials = new List<LoginCredential>();

        if (inputs.TryGetValue(CredentialsJsonInputKey, out var credentialsJson) &&
            !string.IsNullOrWhiteSpace(credentialsJson))
        {
            credentials.AddRange(ParseCredentialsJson(credentialsJson));
        }

        if (inputs.TryGetValue("username", out var username) && !string.IsNullOrWhiteSpace(username) &&
            inputs.TryGetValue("password", out var password) && !string.IsNullOrWhiteSpace(password))
        {
            credentials.Add(new LoginCredential(username.Trim(), password.Trim()));
        }

        var deduped = credentials
            .Where(c => !string.IsNullOrWhiteSpace(c.Username) && !string.IsNullOrWhiteSpace(c.Password))
            .DistinctBy(c => $"{c.Username}\n{c.Password}", StringComparer.Ordinal)
            .ToList();

        return deduped;
    }

    private static IReadOnlyList<LoginCredential> ParseCredentialsJson(string credentialsJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(credentialsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return [];

            var credentials = new List<LoginCredential>();
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                    continue;

                var username = GetJsonString(item, "username") ?? GetJsonString(item, "user");
                var password = GetJsonString(item, "password") ?? GetJsonString(item, "pass");

                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                    continue;

                credentials.Add(new LoginCredential(username.Trim(), password.Trim()));
            }

            return credentials;
        }
        catch
        {
            return [];
        }
    }

    private static string? GetJsonString(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out var exact))
            return exact.ValueKind == JsonValueKind.String ? exact.GetString() : exact.ToString();

        foreach (var prop in obj.EnumerateObject())
        {
            if (!prop.Name.Equals(propertyName, StringComparison.OrdinalIgnoreCase))
                continue;
            return prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() : prop.Value.ToString();
        }

        return null;
    }

    private static IReadOnlyDictionary<string, string> BuildLoginInputs(
        IReadOnlyDictionary<string, string> baseInputs,
        string targetUrl,
        LoginCredential credential)
    {
        var inputs = new Dictionary<string, string>(baseInputs, StringComparer.OrdinalIgnoreCase)
        {
            ["url"] = targetUrl,
            ["username"] = credential.Username,
            ["password"] = credential.Password,
            ["login_account"] = credential.Username
        };
        return inputs;
    }

    private static string? ResolveLoginRefreshUrl(
        string? loginCandidatesRaw,
        IReadOnlyDictionary<string, string> inputs)
    {
        if (!string.IsNullOrWhiteSpace(loginCandidatesRaw))
        {
            string? firstAbsolute = null;
            foreach (var candidate in loginCandidatesRaw.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri))
                    continue;

                var normalized = new UriBuilder(uri) { Fragment = string.Empty }.Uri.AbsoluteUri;
                firstAbsolute ??= normalized;

                if (normalized.Contains("login", StringComparison.OrdinalIgnoreCase))
                    return normalized;
            }

            if (!string.IsNullOrWhiteSpace(firstAbsolute))
                return firstAbsolute;
        }

        if (inputs.TryGetValue("url", out var inputUrl) &&
            !string.IsNullOrWhiteSpace(inputUrl) &&
            Uri.TryCreate(inputUrl, UriKind.Absolute, out var parsedInputUrl))
        {
            return new UriBuilder(parsedInputUrl) { Fragment = string.Empty }.Uri.AbsoluteUri;
        }

        return null;
    }

    private static bool IsTruthy(string value)
    {
        return value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("1", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("y", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasDetectedPlatformFingerprint(AgentContext context)
    {
        var detectedOs = context.Get(DetectedOsContextKey);
        var detectedWebServer = context.Get(DetectedWebServerContextKey);
        return IsKnownFingerprintValue(detectedOs) || IsKnownFingerprintValue(detectedWebServer);
    }

    private static bool IsKnownFingerprintValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;

        var trimmed = value.Trim();
        return !trimmed.Equals("unknown", StringComparison.OrdinalIgnoreCase) &&
               !trimmed.Equals("undetermined", StringComparison.OrdinalIgnoreCase);
    }

    private static int CountHeaderArtifacts(string? headerArtifactsJson)
    {
        if (string.IsNullOrWhiteSpace(headerArtifactsJson))
            return 0;

        try
        {
            using var doc = JsonDocument.Parse(headerArtifactsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return 0;

            var count = 0;
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                    continue;

                var headersText = GetJsonString(item, "HeadersText") ?? GetJsonString(item, "headersText");
                if (!string.IsNullOrWhiteSpace(headersText))
                    count++;
            }

            return count;
        }
        catch
        {
            return 0;
        }
    }

    private static IReadOnlyList<string> ResolveScannerTargets(AgentRunRequest request, string? fallbackUrl)
    {
        var targets = ParseSelectedTestPages(request.Inputs);
        if (targets.Count > 0)
            return targets;

        if (!string.IsNullOrWhiteSpace(fallbackUrl) &&
            Uri.TryCreate(fallbackUrl, UriKind.Absolute, out var parsedFallback))
        {
            var normalizedFallback = new UriBuilder(parsedFallback) { Fragment = string.Empty }.Uri.AbsoluteUri;
            return [normalizedFallback];
        }

        return [];
    }

    private static IReadOnlyList<string> ParseSelectedTestPages(IReadOnlyDictionary<string, string> inputs)
    {
        if (!inputs.TryGetValue(SelectedTestPagesInputKey, out var selectedPagesJson) ||
            string.IsNullOrWhiteSpace(selectedPagesJson))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(selectedPagesJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return [];

            var targets = new List<string>();
            foreach (var page in doc.RootElement.EnumerateArray())
            {
                if (page.ValueKind != JsonValueKind.String)
                    continue;

                var raw = page.GetString();
                if (string.IsNullOrWhiteSpace(raw) ||
                    !Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri) ||
                    !IsLikelyScannerTarget(uri))
                {
                    continue;
                }

                var normalized = new UriBuilder(uri) { Fragment = string.Empty }.Uri.AbsoluteUri;
                targets.Add(normalized);
            }

            return targets
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    private static bool IsLikelyScannerTarget(Uri uri)
    {
        var extension = Path.GetExtension(uri.AbsolutePath);
        if (string.IsNullOrWhiteSpace(extension))
            return true;

        return !NonScannerExtensions.Contains(extension);
    }

    private static readonly HashSet<string> NonScannerExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".css", ".js", ".map",
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg", ".ico", ".tif", ".tiff", ".avif",
        ".mp3", ".wav", ".ogg", ".m4a", ".aac", ".flac",
        ".mp4", ".webm", ".avi", ".mov", ".mkv", ".wmv", ".m4v",
        ".woff", ".woff2", ".ttf", ".otf", ".eot"
    };

    private static bool TryExtractDomainFromUrl(string rawUrl, out string domain)
    {
        domain = string.Empty;
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
            return false;

        var host = (uri.Host ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(host))
            return false;
        if (IPAddress.TryParse(host, out _))
            return false;
        if (!host.Contains('.', StringComparison.Ordinal))
            return false;

        domain = host;
        return true;
    }

    private sealed record AttackTaskSelection(
        bool IncludeSqli,
        bool IncludeLfi,
        bool IncludeXss,
        bool IncludeFuzz,
        bool IncludeUpload,
        bool IsFocusedMode);

    private sealed record LoginCredential(string Username, string Password);
}
