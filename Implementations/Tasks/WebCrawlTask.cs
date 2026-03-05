using System.Text.Json;
using RTFMv2.Agents.Abstractions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// WebCrawlTask orchestrates all three web-crawl tools in sequence:
///   1. HtmlLinkExtractorTool — BFS link extraction from live HTML pages
///   2. GobusterTool          — wordlist-based directory brute-force
///   3. DirbTool              — dirb directory brute-force
///
/// Error correction is applied at the task level so that tool failures are
/// recovered from where possible (wrong wordlist path, unsupported cookie flag, etc.)
/// rather than failing the entire crawl.
///
/// Success criteria: at least one tool produced discovered URLs.
/// All discovered URLs are deduplicated and stored as a ContextPatch for the AgentManager.
/// </summary>
public sealed class WebCrawlTask : TaskBase
{
    private const string HtmlExtractorToolId = "html-link-extractor-tool";
    private const string GobusterToolId      = "gobuster-tool";
    private const string DirbToolId          = "dirb-tool";

    private static readonly string[] AltWordlistPaths =
    [
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/dirb/wordlists/common.txt",
        "/usr/share/wordlists/common.txt"
    ];

    public WebCrawlTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "web-crawl-task",
        Name: "Web Crawl and Directory Enumeration",
        Category: "reconnaissance",
        Description: "Crawls a web application to discover pages and directories. " +
                     "Runs HTML link extraction, gobuster, and dirb in sequence. " +
                     "Applies task-level error correction for missing binaries and wordlists.",
        RequiredContextKeys: ["url"],
        SuccessCriteria:
        [
            "HTML crawl returned at least one visited page.",
            "At least one tool discovered URLs."
        ],
        FailureCriteria:
        [
            "All three tools failed with no URLs discovered.",
            "Target URL is missing or invalid."
        ],
        AllowedToolIds: [HtmlExtractorToolId, GobusterToolId, DirbToolId],
        Impact: ImpactLevel.ActiveLow,
        MaxToolRetries: 2,
        MaxDuration: TimeSpan.FromMinutes(10));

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

        TryGetInput(request, "url", out var url);

        // Track which tools ran successfully and what URLs each found
        var toolUrlSets = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        var htmlExtractorSucceeded = false;
        string? htmlArtifactsJson  = null;
        string? headerArtifactsJson = null;

        // ── 1. HTML Link Extractor ────────────────────────────────────────────
        var htmlTool = GetAllowedTool(HtmlExtractorToolId, ids);
        if (htmlTool is not null)
        {
            var htmlResult = await RunToolWithProgressAsync(
                htmlTool, request, context, evidenceRecord, ids, progress, cancellationToken)
                .ConfigureAwait(false);

            if (!htmlResult.IsSuccess)
            {
                htmlResult = await TryCorrectAndRetryAsync(
                    htmlTool, htmlResult, request, context, evidenceRecord, ids, progress, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (htmlResult.IsSuccess)
            {
                htmlExtractorSucceeded = true;
                var urls = ExtractUrlList(htmlResult);
                if (urls.Count > 0)
                {
                    toolUrlSets[HtmlExtractorToolId] = urls;
                    foreach (var u in urls)
                        evidenceRecord.AddFact($"[html-link-extractor] {u}");
                }

                // Serialize per-page HTML captures for downstream ClientSideInvestigatorTask
                var htmlCaptures = htmlResult.Evidence
                    .Where(a => a.Type == ArtifactType.Html &&
                                a.Description.StartsWith("Page: ", StringComparison.OrdinalIgnoreCase) &&
                                !string.IsNullOrWhiteSpace(a.InlineData))
                    .Select(a => new { Url = a.Description["Page: ".Length..], Html = a.InlineData! })
                    .ToList();

                if (htmlCaptures.Count > 0)
                    htmlArtifactsJson = JsonSerializer.Serialize(htmlCaptures);

                // Persist captured headers for downstream tasks (e.g., SQLi request-file fallback).
                var headerCaptures = htmlResult.Evidence
                    .Where(a => a.Type == ArtifactType.Header &&
                                a.Description.StartsWith("Headers: ", StringComparison.OrdinalIgnoreCase) &&
                                !string.IsNullOrWhiteSpace(a.InlineData))
                    .Select(a => new
                    {
                        Url = a.Description["Headers: ".Length..],
                        HeadersText = a.InlineData!
                    })
                    .ToList();

                if (headerCaptures.Count > 0)
                    headerArtifactsJson = JsonSerializer.Serialize(headerCaptures);
            }
        }
        else
        {
            Logger.Warning($"WebCrawlTask: tool '{HtmlExtractorToolId}' is not registered.", ids);
            evidenceRecord.AddDecision($"Tool '{HtmlExtractorToolId}' not available — skipping.");
        }

        // ── 2. Gobuster ───────────────────────────────────────────────────────
        var gobusterTool = GetAllowedTool(GobusterToolId, ids);
        if (gobusterTool is not null)
        {
            var gobusterResult = await RunToolWithProgressAsync(
                gobusterTool, request, context, evidenceRecord, ids, progress, cancellationToken)
                .ConfigureAwait(false);

            if (!gobusterResult.IsSuccess)
            {
                gobusterResult = await TryCorrectAndRetryAsync(
                    gobusterTool, gobusterResult, request, context, evidenceRecord, ids, progress, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (gobusterResult.IsSuccess)
            {
                var urls = ExtractUrlList(gobusterResult);
                if (urls.Count > 0)
                {
                    toolUrlSets[GobusterToolId] = urls;
                    foreach (var u in urls)
                        evidenceRecord.AddFact($"[gobuster] {u}");
                }
            }
        }
        else
        {
            Logger.Warning($"WebCrawlTask: tool '{GobusterToolId}' is not registered.", ids);
            evidenceRecord.AddDecision($"Tool '{GobusterToolId}' not available — skipping.");
        }

        // ── 3. Dirb ───────────────────────────────────────────────────────────
        var dirbTool = GetAllowedTool(DirbToolId, ids);
        if (dirbTool is not null)
        {
            var dirbResult = await RunToolWithProgressAsync(
                dirbTool, request, context, evidenceRecord, ids, progress, cancellationToken)
                .ConfigureAwait(false);

            if (!dirbResult.IsSuccess)
            {
                dirbResult = await TryCorrectAndRetryAsync(
                    dirbTool, dirbResult, request, context, evidenceRecord, ids, progress, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (dirbResult.IsSuccess)
            {
                var urls = ExtractUrlList(dirbResult);
                if (urls.Count > 0)
                {
                    toolUrlSets[DirbToolId] = urls;
                    foreach (var u in urls)
                        evidenceRecord.AddFact($"[dirb] {u}");
                }
            }
        }
        else
        {
            Logger.Warning($"WebCrawlTask: tool '{DirbToolId}' is not registered.", ids);
            evidenceRecord.AddDecision($"Tool '{DirbToolId}' not available — skipping.");
        }

        // ── Aggregate and deduplicate all discovered URLs ─────────────────────
        var allUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var set in toolUrlSets.Values)
            foreach (var u in set)
                allUrls.Add(u);

        var discoveredUrlsJson = JsonSerializer.Serialize(allUrls.OrderBy(u => u, StringComparer.OrdinalIgnoreCase).ToList());
        var totalFound = allUrls.Count;

        evidenceRecord.AddFact($"Total unique URLs discovered: {totalFound}");
        Logger.Info($"WebCrawlTask: crawl complete. {totalFound} unique URLs from {toolUrlSets.Count} tool(s).", ids);

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("discovered_urls_json", discoveredUrlsJson),
            ContextPatch.Set("crawl_complete",        "true")
        };

        if (!string.IsNullOrEmpty(htmlArtifactsJson))
            contextPatches.Add(ContextPatch.Set("html_artifacts_json", htmlArtifactsJson));

        if (!string.IsNullOrEmpty(headerArtifactsJson))
            contextPatches.Add(ContextPatch.Set("header_artifacts_json", headerArtifactsJson));

        // ── Determine outcome ─────────────────────────────────────────────────
        var anyToolSucceeded  = toolUrlSets.Count > 0 || htmlExtractorSucceeded;
        var onlyBruteForce    = !htmlExtractorSucceeded && toolUrlSets.Count > 0;

        TaskRunStatus finalStatus;
        string whyText;

        if (!anyToolSucceeded)
        {
            finalStatus = TaskRunStatus.Failed;
            whyText     = "All crawl tools failed to execute or returned no results.";
        }
        else if (onlyBruteForce)
        {
            finalStatus = TaskRunStatus.Partial;
            whyText     = $"HTML extractor did not succeed; brute-force tools found {totalFound} URL(s).";
        }
        else
        {
            finalStatus = TaskRunStatus.Succeeded;
            whyText     = $"Crawl completed. {totalFound} unique URL(s) discovered across {toolUrlSets.Count} tool(s).";
        }

        var summary = new TaskExecutionSummary(
            FinalStatus: finalStatus,
            WhatAttempted: $"Crawled {url} using HTML link extraction, gobuster, and dirb.",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed: whyText,
            RecommendedNextTasks: finalStatus != TaskRunStatus.Failed
                ? ["parameter-investigation-task", "xss-scan-task", "authenticated-crawl-task"]
                : [],
            ContextPatchProposals: contextPatches);

        if (finalStatus == TaskRunStatus.Failed)
            return BuildFailure("web-crawl-task", TaskRunStatus.Failed, evidenceRecord, summary, [], ids, startedAt);

        return BuildSuccess("web-crawl-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    // ── Tool execution helper ─────────────────────────────────────────────────

    private static async Task<ToolRunResult> RunToolWithProgressAsync(
        ITool tool,
        TaskRunRequest request,
        AgentContext context,
        TaskEvidenceRecord evidenceRecord,
        CorrelationIds ids,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken)
    {
        ReportProgress(progress, "tool-start", $"Executing '{tool.Metadata.Name}'.", ids);

        // Enrich tool inputs from AgentContext populated by any preceding tasks (e.g. LoginTask):
        //
        // 1. Auth cookies — SeleniumLoginTool stores cookies newline-separated; Cookie header needs semicolons.
        // 2. Crawl URL   — After login the original URL is the login page; replace it with the post-login
        //                  landing page so tools enumerate the authenticated area instead.
        //                  HTML extractor starts BFS from the exact post-login page.
        //                  Brute-force tools (gobuster, dirb) enumerate its parent directory.
        IReadOnlyDictionary<string, string> effectiveInputs = request.Inputs;

        var hasCookiesInput = request.Inputs.TryGetValue("cookies", out var existingCookies)
                              && !string.IsNullOrWhiteSpace(existingCookies);
        var postLoginUrl    = context.PostLoginUrl;
        var hasPostLoginUrl = !string.IsNullOrWhiteSpace(postLoginUrl);

        if ((!hasCookiesInput && context.AuthCookies.Count > 0) || hasPostLoginUrl)
        {
            var enriched = new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase);

            if (!hasCookiesInput && context.AuthCookies.Count > 0)
                enriched["cookies"] = string.Join("; ", context.AuthCookies);

            if (hasPostLoginUrl)
            {
                // HTML extractor does BFS from the authenticated landing page itself.
                // Brute-force tools need the parent directory as the enumeration base.
                enriched["url"] = tool.Metadata.ToolId == HtmlExtractorToolId
                    ? postLoginUrl!
                    : GetBaseDirectory(postLoginUrl!);
            }

            effectiveInputs = enriched;
        }

        var toolRequest = new ToolRunRequest(
            tool.Metadata.ToolId,
            effectiveInputs,
            request.SafetyPolicy,
            ids,
            request.WorkingDirectory);

        var toolResult = await tool.ExecuteAsync(toolRequest, context, cancellationToken).ConfigureAwait(false);
        evidenceRecord.AddToolRun(toolResult);

        var urlCount = CountDiscoveredUrls(toolResult);
        ReportProgress(progress, "tool-complete",
            $"Tool '{tool.Metadata.Name}' completed: {toolResult.Status}. Found {urlCount} URL(s).", ids);

        return toolResult;
    }

    // ── Task-level error correction ───────────────────────────────────────────

    private async Task<ToolRunResult> TryCorrectAndRetryAsync(
        ITool tool,
        ToolRunResult toolResult,
        TaskRunRequest request,
        AgentContext context,
        TaskEvidenceRecord evidenceRecord,
        CorrelationIds ids,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken)
    {
        var errorType = toolResult.Error?.ErrorType ?? string.Empty;
        var toolName  = tool.Metadata.Name;

        switch (errorType)
        {
            case "BinaryNotFound":
                ReportProgress(progress, "tool-skipped",
                    $"'{toolName}' not available (binary not found). Skipping.", ids);
                Logger.Warning($"WebCrawlTask: '{tool.Metadata.ToolId}' binary not found — skipping.", ids);
                return toolResult;  // No retry possible

            case "WordlistNotFound":
            {
                var currentWordlist = request.Inputs.TryGetValue("wordlist", out var wl) ? wl : string.Empty;
                foreach (var alt in AltWordlistPaths.Where(p => !p.Equals(currentWordlist, StringComparison.OrdinalIgnoreCase)))
                {
                    ReportProgress(progress, "tool-retry",
                        $"Retrying '{toolName}' with wordlist '{alt}'.", ids);
                    Logger.Info($"WebCrawlTask: retrying '{tool.Metadata.ToolId}' with wordlist '{alt}'.", ids);

                    var retryInputs = new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)
                    {
                        ["wordlist"] = alt
                    };

                    var retryRequest = new ToolRunRequest(
                        tool.Metadata.ToolId,
                        retryInputs,
                        request.SafetyPolicy,
                        ids,
                        request.WorkingDirectory);

                    var retryResult = await tool.ExecuteAsync(retryRequest, context, cancellationToken).ConfigureAwait(false);
                    evidenceRecord.AddToolRun(retryResult);
                    evidenceRecord.AddDecision($"Retried '{tool.Metadata.ToolId}' with wordlist '{alt}': {retryResult.Status}");

                    if (retryResult.IsSuccess) return retryResult;
                    currentWordlist = alt;  // Don't retry the same alt twice
                }

                return toolResult;  // All alts exhausted
            }

            case "CookieFlagError":
            {
                ReportProgress(progress, "tool-retry",
                    $"Retrying '{toolName}' with short cookie flag (-c).", ids);
                Logger.Info($"WebCrawlTask: retrying '{tool.Metadata.ToolId}' with cookieMode=short.", ids);

                var retryInputs = new Dictionary<string, string>(request.Inputs, StringComparer.OrdinalIgnoreCase)
                {
                    ["cookieMode"] = "short"
                };

                var retryRequest = new ToolRunRequest(
                    tool.Metadata.ToolId,
                    retryInputs,
                    request.SafetyPolicy,
                    ids,
                    request.WorkingDirectory);

                var retryResult = await tool.ExecuteAsync(retryRequest, context, cancellationToken).ConfigureAwait(false);
                evidenceRecord.AddToolRun(retryResult);
                evidenceRecord.AddDecision($"Retried '{tool.Metadata.ToolId}' with short cookie flag: {retryResult.Status}");
                return retryResult;
            }

            default:
                Logger.Warning(
                    $"WebCrawlTask: '{tool.Metadata.ToolId}' failed ({errorType}): {toolResult.Error?.Message}. Continuing.",
                    ids);
                evidenceRecord.AddDecision(
                    $"'{tool.Metadata.ToolId}' failed ({errorType}): {toolResult.Error?.Message}. No retry strategy — continuing.");
                return toolResult;
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static IReadOnlyList<string> ExtractUrlList(ToolRunResult result)
    {
        if (result.ParsedData?.TryGetValue("discoveredUrlsJson", out var json) != true
            || string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<string>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private static int CountDiscoveredUrls(ToolRunResult result)
    {
        var urls = ExtractUrlList(result);
        return urls.Count;
    }

    /// <summary>
    /// Returns the parent directory of a URL, with a trailing slash.
    /// e.g. http://host/dvwa/index.php → http://host/dvwa/
    ///      http://host/dvwa/          → http://host/dvwa/
    /// </summary>
    private static string GetBaseDirectory(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return url;

        var path      = uri.AbsolutePath;
        var lastSlash = path.LastIndexOf('/');
        var dir       = lastSlash >= 0 ? path[..(lastSlash + 1)] : "/";

        return $"{uri.Scheme}://{uri.Authority}{dir}";
    }
}
