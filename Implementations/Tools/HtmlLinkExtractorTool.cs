using System.Net;
using System.Text;
using System.Text.Json;
using HtmlAgilityPack;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Crawls a web application via HTML parsing: follows links within the same origin,
/// extracts all in-page URLs (anchors, forms, scripts, links, images), and captures
/// the HTML of every visited page as an evidence artifact.
/// Ported from AiLab.Tools.WebCrawl.HtmlCrawlTool.
/// </summary>
public sealed class HtmlLinkExtractorTool : ToolBase
{
    private const int DefaultMaxDepth = 5;
    private const int DefaultMaxPages = 50;
    private const int DefaultRequestTimeoutSeconds = 15;
    private const int MaxHtmlLength = 20_000;

    private readonly HttpClient _httpClient;

    public HtmlLinkExtractorTool(AuditLogger logger, ProcessRunner processRunner, HttpClient? httpClient = null)
        : base(logger, processRunner)
    {
        _httpClient = httpClient ?? new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = true,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        });
    }

    public override ToolMetadata Metadata => new(
        ToolId: "html-link-extractor-tool",
        Name: "HTML Link Extractor",
        Category: "reconnaissance",
        Description: "Crawls a web application by following HTML links within the same origin. " +
                     "Captures page HTML and discovers URLs via anchor, form, script, link, and image tags.",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.Passive,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"]                    = new("string", "Root URL to begin crawling.", true),
            ["cookies"]                = new("string", "Cookie header value (e.g. session=abc123).", false),
            ["maxDepth"]               = new("int",    "Max crawl depth. Default 5, max 6.", false, "5"),
            ["maxPages"]               = new("int",    "Max pages to visit. Default 50, max 500.", false, "50"),
            ["requestTimeoutSeconds"]  = new("int",    "Per-request HTTP timeout in seconds. Default 15.", false, "15")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["discoveredUrlsJson"] = "JSON array of discovered URL strings.",
            ["pagesVisited"]       = "Number of pages actually visited.",
            ["discoveredLinkCount"] = "Total unique links discovered.",
            ["crawledUrl"]         = "The root URL that was crawled."
        },
        CommandTemplates: [
            new CommandTemplate("default", "BFS HTML crawl", "HttpClient BFS + HtmlAgilityPack",
                "GET {url}", new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        var desc = $"[DRY-RUN] Would BFS-crawl '{url}' (maxDepth={GetBoundedInt(request, "maxDepth", DefaultMaxDepth, 1, 6)}, " +
                   $"maxPages={GetBoundedInt(request, "maxPages", DefaultMaxPages, 1, 500)}).";
        return Task.FromResult(new ToolRunResult(
            Metadata.ToolId, ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run description", desc)],
            desc, null, null, [], [], ["default"],
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, request.CorrelationIds));
    }

    protected override async Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        if (!TryGetInput(request, "url", out var url))
        {
            return BuildTypedFailure("MissingUrl", "Required input 'url' is missing.", string.Empty, ids, startedAt);
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var rootUri))
        {
            return BuildTypedFailure("InvalidUrl", $"Input 'url' is not a valid absolute URL: {url}", string.Empty, ids, startedAt);
        }

        var cookieHeader   = TryGetInput(request, "cookies", out var c) ? c : string.Empty;
        var maxDepth       = GetBoundedInt(request, "maxDepth",              DefaultMaxDepth,              1, 6);
        var maxPages       = GetBoundedInt(request, "maxPages",              DefaultMaxPages,              1, 500);
        var timeoutSeconds = GetBoundedInt(request, "requestTimeoutSeconds", DefaultRequestTimeoutSeconds, 1, 120);
        var timeout        = TimeSpan.FromSeconds(timeoutSeconds);

        Logger.Info($"HtmlLinkExtractorTool: crawling {url} (maxDepth={maxDepth}, maxPages={maxPages})", ids);

        var queue        = new Queue<(Uri Url, int Depth)>();
        var visitedPages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var discovered   = new Dictionary<string, CrawlLinkPayload>(StringComparer.OrdinalIgnoreCase);
        var htmlArtifacts = new List<EvidenceArtifact>();

        queue.Enqueue((rootUri, 0));

        while (queue.Count > 0 && visitedPages.Count < maxPages && !cancellationToken.IsCancellationRequested)
        {
            var (currentUrl, depth) = queue.Dequeue();
            if (LooksLikeLogoutUri(currentUrl))
                continue;
            if (depth > maxDepth || !visitedPages.Add(currentUrl.AbsoluteUri))
                continue;

            var (html, headersText) = await FetchHtmlAsync(currentUrl, cookieHeader, timeout, cancellationToken).ConfigureAwait(false);
            if (headersText is not null)
            {
                htmlArtifacts.Add(EvidenceArtifact.FromInlineData(
                    ArtifactType.Header,
                    $"Headers: {currentUrl.AbsoluteUri}",
                    headersText));
            }

            if (string.IsNullOrWhiteSpace(html))
                continue;

            // Save HTML artifact for every page visited
            htmlArtifacts.Add(EvidenceArtifact.FromInlineData(
                ArtifactType.Html,
                $"Page: {currentUrl.AbsoluteUri}",
                Limit(html, MaxHtmlLength)));

            foreach (var discoveredUrl in ExtractLinks(html, currentUrl))
            {
                if (!SameOrigin(rootUri, discoveredUrl))
                    continue;
                if (LooksLikeLogoutUri(discoveredUrl))
                    continue;

                var key = discoveredUrl.AbsoluteUri;
                if (!discovered.ContainsKey(key))
                {
                    discovered[key] = new CrawlLinkPayload(
                        currentUrl.AbsoluteUri, key, "html-parse", 0);
                }

                if (depth < maxDepth && !visitedPages.Contains(key))
                    queue.Enqueue((discoveredUrl, depth + 1));
            }
        }

        // Probe status codes for discovered links
        foreach (var item in discovered.Values)
        {
            if (cancellationToken.IsCancellationRequested) break;
            item.HttpStatusCode = await ProbeStatusCodeAsync(item.DiscoveredUrl, cookieHeader, timeout, cancellationToken)
                .ConfigureAwait(false);
        }

        if (visitedPages.Count == 0)
        {
            return BuildTypedFailure("NoHtmlFetched",
                $"No HTML could be fetched from '{url}'. The server may be unreachable, returned non-HTML, or timed out.",
                string.Empty, ids, startedAt);
        }

        var discoveredList = discovered.Values.OrderBy(x => x.DiscoveredUrl, StringComparer.OrdinalIgnoreCase).ToList();
        var urlStrings     = discoveredList.Select(x => x.DiscoveredUrl).ToList();

        // Payload artifact (for audit — includes source/method/status)
        var payloadArtifact = EvidenceArtifact.FromInlineData(
            ArtifactType.ParsedData,
            "Discovered links payload",
            JsonSerializer.Serialize(discoveredList));

        var allEvidence = new List<EvidenceArtifact>(htmlArtifacts) { payloadArtifact };

        var parsedData = new Dictionary<string, string>
        {
            ["discoveredUrlsJson"]  = JsonSerializer.Serialize(urlStrings),
            ["pagesVisited"]        = visitedPages.Count.ToString(),
            ["discoveredLinkCount"] = discoveredList.Count.ToString(),
            ["crawledUrl"]          = rootUri.AbsoluteUri
        };

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("crawled_url",         rootUri.AbsoluteUri),
            ContextPatch.Set("html_pages_captured", visitedPages.Count.ToString())
        };

        var rawOutput = $"Crawled {visitedPages.Count} page(s), discovered {discoveredList.Count} link(s).";
        Logger.Info($"HtmlLinkExtractorTool: {rawOutput}", ids);

        return BuildSuccess(allEvidence, rawOutput, parsedData, contextPatches, [], ids, startedAt);
    }

    // ── HTTP helpers ──────────────────────────────────────────────────────────

    private async Task<(string? Html, string? HeadersText)> FetchHtmlAsync(Uri url, string cookieHeader, TimeSpan timeout, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (!string.IsNullOrWhiteSpace(cookieHeader))
            request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        try
        {
            using var response = await _httpClient.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);

            var sb = new StringBuilder();
            sb.AppendLine("[request]");
            sb.AppendLine($"{request.Method} {url.PathAndQuery} HTTP/1.1");
            sb.AppendLine($"Host: {url.Authority}");
            foreach (var h in request.Headers)
                sb.AppendLine($"{h.Key}: {string.Join(", ", h.Value)}");
            sb.AppendLine();

            sb.AppendLine("[response]");
            sb.AppendLine($"HTTP/{response.Version} {(int)response.StatusCode} {response.ReasonPhrase}");
            foreach (var h in response.Headers)
                sb.AppendLine($"{h.Key}: {string.Join(", ", h.Value)}");
            foreach (var h in response.Content.Headers)
                sb.AppendLine($"{h.Key}: {string.Join(", ", h.Value)}");
            var headersText = sb.ToString().TrimEnd();

            var mediaType = response.Content.Headers.ContentType?.MediaType;
            if (!string.IsNullOrWhiteSpace(mediaType) &&
                !mediaType.Contains("html", StringComparison.OrdinalIgnoreCase) &&
                !mediaType.Contains("xml",  StringComparison.OrdinalIgnoreCase))
            {
                return (null, headersText);
            }

            var html = await response.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
            return (html, headersText);
        }
        catch { return (null, null); }
    }

    private async Task<int> ProbeStatusCodeAsync(string absoluteUrl, string cookieHeader, TimeSpan timeout, CancellationToken ct)
    {
        if (!Uri.TryCreate(absoluteUrl, UriKind.Absolute, out var uri)) return 0;

        var headStatus = await SendForStatusAsync(HttpMethod.Head, uri, cookieHeader, timeout, ct).ConfigureAwait(false);
        if (headStatus == 0) return 0;
        if (headStatus is 405 or 501)
            return await SendForStatusAsync(HttpMethod.Get, uri, cookieHeader, timeout, ct).ConfigureAwait(false);
        return headStatus;
    }

    private async Task<int> SendForStatusAsync(HttpMethod method, Uri uri, string cookieHeader, TimeSpan timeout, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, uri);
        if (!string.IsNullOrWhiteSpace(cookieHeader))
            request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);
        try
        {
            using var response = await _httpClient.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
            return (int)response.StatusCode;
        }
        catch { return 0; }
    }

    // ── Link extraction ───────────────────────────────────────────────────────

    private static IEnumerable<Uri> ExtractLinks(string html, Uri currentUrl)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var document = new HtmlDocument();
        document.LoadHtml(html);

        foreach (var (xpath, attr) in LinkSelectors)
        {
            var nodes = document.DocumentNode.SelectNodes(xpath);
            if (nodes is null) continue;

            foreach (var node in nodes)
            {
                var raw       = node.GetAttributeValue(attr, string.Empty)?.Trim();
                var normalized = NormalizeUri(currentUrl, raw);
                if (normalized is not null && seen.Add(normalized.AbsoluteUri))
                    yield return normalized;
            }
        }
    }

    private static Uri? NormalizeUri(Uri currentUrl, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) ||
            raw.StartsWith("#",           StringComparison.Ordinal) ||
            raw.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith("mailto:",     StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith("data:",       StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith("tel:",        StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!Uri.TryCreate(currentUrl, raw, out var resolved)) return null;

        if (!resolved.Scheme.Equals("http",  StringComparison.OrdinalIgnoreCase) &&
            !resolved.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return new UriBuilder(resolved) { Fragment = string.Empty }.Uri;
    }

    private static bool SameOrigin(Uri left, Uri right) =>
        string.Equals(left.Scheme, right.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.Host,   right.Host,   StringComparison.OrdinalIgnoreCase) &&
        left.Port == right.Port;

    private static bool LooksLikeLogoutUri(Uri uri)
    {
        var path = uri.AbsolutePath.ToLowerInvariant();
        if (path.Contains("logout", StringComparison.Ordinal) ||
            path.Contains("logoff", StringComparison.Ordinal) ||
            path.Contains("signout", StringComparison.Ordinal) ||
            path.Contains("sign-out", StringComparison.Ordinal))
        {
            return true;
        }

        var query = uri.Query.ToLowerInvariant();
        return query.Contains("logout", StringComparison.Ordinal) ||
               query.Contains("logoff", StringComparison.Ordinal) ||
               query.Contains("signout", StringComparison.Ordinal) ||
               query.Contains("sign-out", StringComparison.Ordinal);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static int GetBoundedInt(ToolRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    private static string Limit(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength] + "\n...[truncated]";

    /// <summary>Builds a failure result with a typed ErrorType string.</summary>
    private ToolRunResult BuildTypedFailure(
        string errorType, string message, string rawOutput,
        CorrelationIds ids, DateTimeOffset startedAt, string? likelyCause = null) =>
        new(Metadata.ToolId, ToolRunStatus.Failed, [], rawOutput, null,
            new ToolRunError(errorType, message, likelyCause),
            [], [], [], startedAt, DateTimeOffset.UtcNow, ids);

    private static readonly (string XPath, string Attribute)[] LinkSelectors =
    [
        ("//a[@href]",      "href"),
        ("//form[@action]", "action"),
        ("//script[@src]",  "src"),
        ("//link[@href]",   "href"),
        ("//img[@src]",     "src")
    ];

    private sealed class CrawlLinkPayload(string sourceUrl, string discoveredUrl, string discoveryMethod, int httpStatusCode)
    {
        public string SourceUrl        { get; } = sourceUrl;
        public string DiscoveredUrl    { get; } = discoveredUrl;
        public string DiscoveryMethod  { get; } = discoveryMethod;
        public int    HttpStatusCode   { get; set; } = httpStatusCode;
    }
}
