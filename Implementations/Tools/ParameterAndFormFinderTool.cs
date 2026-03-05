using System.Text.Json;
using HtmlAgilityPack;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Parses HTML using HtmlAgilityPack to extract forms, input fields, and query-string parameters.
/// Detects login forms (forms that contain both a username-type field and a password field).
///
/// No AI or network requests required — purely static HTML analysis.
///
/// Input:  "url" (page URL, used to resolve relative form actions) + "html" (page HTML source)
/// Output: "formsJson"        — array of {action, method, inputs[], isLoginForm}
///         "hasLoginForm"     — "true" / "false"
///         "loginFormAction"  — resolved absolute URL of first login form action, or ""
///         "queryParamsJson"  — unique query parameter names seen in same-host anchor hrefs
///         "summary"
/// </summary>
public sealed class ParameterAndFormFinderTool : ToolBase
{
    public ParameterAndFormFinderTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "parameter-form-finder-tool",
        Name: "Parameter & Form Finder",
        Category: "client-side-investigation",
        Description: "Parses HTML to extract form fields, input parameters, and query-string parameters. " +
                     "Detects login forms (password field + username field).",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.Passive,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"]  = new("string", "Page URL — used to resolve relative form actions.", true),
            ["html"] = new("string", "Raw HTML source of the page.", true)
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["formsJson"]       = "JSON array of form objects with action, method, inputs, and isLoginForm.",
            ["hasLoginForm"]    = "\"true\" if at least one login form was detected, otherwise \"false\".",
            ["loginFormAction"] = "Resolved absolute URL of the first login form's action, or empty string.",
            ["queryParamsJson"] = "JSON array of unique query parameter names from same-host links.",
            ["summary"]         = "Short summary of what was found."
        },
        CommandTemplates: [
            new CommandTemplate("default", "HTML form/param extraction", "HtmlAgilityPack parsing",
                                "parse {url}", new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        var description = $"[DRY-RUN] Would parse forms and parameters from '{url}'.";
        return Task.FromResult(new ToolRunResult(
            Metadata.ToolId, ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run", description)],
            description, null, null, [], [], ["default"],
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, request.CorrelationIds));
    }

    protected override Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        if (!TryGetInput(request, "url",  out var url) ||
            !TryGetInput(request, "html", out var html))
        {
            return Task.FromResult(BuildFailure(ToolRunStatus.Failed,
                "Missing required inputs: url, html.", string.Empty, ids, startedAt));
        }

        Logger.Info($"ParameterAndFormFinderTool: parsing '{url}'.", ids);

        Uri.TryCreate(url, UriKind.Absolute, out var pageUri);

        var doc = new HtmlDocument();
        doc.LoadHtml(html);

        var forms       = ExtractForms(doc, pageUri);
        var queryParams = ExtractQueryParams(doc, pageUri);

        var loginForm = forms.FirstOrDefault(f => f.IsLoginForm);
        var hasLogin  = loginForm is not null;
        var loginAction = hasLogin ? (loginForm!.Action ?? string.Empty) : string.Empty;

        var formsJson       = JsonSerializer.Serialize(forms);
        var queryParamsJson = JsonSerializer.Serialize(queryParams);
        var combinedJson = JsonSerializer.Serialize(new
        {
            Forms = forms,
            QueryParams = queryParams
        });

        var formCount  = forms.Count;
        var paramCount = queryParams.Count;
        var summary    = $"Found {formCount} form(s) ({(hasLogin ? "including a login form" : "no login form")}) " +
                         $"and {paramCount} unique query parameter(s).";

        var evidence = new List<EvidenceArtifact>
        {
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"Forms & params: {url}", combinedJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["formsJson"]       = formsJson,
            ["hasLoginForm"]    = hasLogin ? "true" : "false",
            ["loginFormAction"] = loginAction,
            ["queryParamsJson"] = queryParamsJson,
            ["summary"]         = summary
        };

        return Task.FromResult(BuildSuccess(
            evidence,
            $"Form/parameter extraction completed for {url}. {summary}",
            parsedData,
            [],
            [],
            ids,
            startedAt));
    }

    // ── Form extraction ──────────────────────────────────────────────────────

    private sealed record FormInput(string Name, string Type, bool IsHidden, string Value);

    private sealed record FormInfo(
        string  Action,
        string  Method,
        IReadOnlyList<FormInput> Inputs,
        bool    IsLoginForm);

    private static IReadOnlyList<FormInfo> ExtractForms(HtmlDocument doc, Uri? pageUri)
    {
        var forms = new List<FormInfo>();

        foreach (var formNode in doc.DocumentNode.SelectNodes("//form") ?? Enumerable.Empty<HtmlNode>())
        {
            var rawAction = formNode.GetAttributeValue("action", string.Empty).Trim();
            var method    = formNode.GetAttributeValue("method", "get").Trim().ToUpperInvariant();
            var action    = ResolveUrl(rawAction, pageUri);

            var inputs = new List<FormInput>();
            foreach (var inputNode in formNode.SelectNodes(".//input|.//select|.//textarea")
                                      ?? Enumerable.Empty<HtmlNode>())
            {
                var name     = inputNode.GetAttributeValue("name", string.Empty).Trim();
                var type     = inputNode.GetAttributeValue("type", "text").Trim().ToLowerInvariant();
                var isHidden = type == "hidden";
                var value    = ExtractInputValue(inputNode, type);
                if (!string.IsNullOrEmpty(name))
                    inputs.Add(new FormInput(name, type, isHidden, value));
            }

            var isLoginForm = IsLoginFormHeuristic(inputs);
            forms.Add(new FormInfo(action, method, inputs, isLoginForm));
        }

        return forms;
    }

    private static string ExtractInputValue(HtmlNode inputNode, string type)
    {
        var explicitValue = inputNode.GetAttributeValue("value", string.Empty)?.Trim() ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(explicitValue))
            return explicitValue;

        if (string.Equals(inputNode.Name, "textarea", StringComparison.OrdinalIgnoreCase))
            return (inputNode.InnerText ?? string.Empty).Trim();

        if (string.Equals(inputNode.Name, "select", StringComparison.OrdinalIgnoreCase))
        {
            var selected = inputNode.SelectSingleNode(".//option[@selected]") ??
                           inputNode.SelectSingleNode(".//option");
            if (selected is null)
                return string.Empty;

            var optionValue = selected.GetAttributeValue("value", string.Empty)?.Trim() ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(optionValue))
                return optionValue;
            return (selected.InnerText ?? string.Empty).Trim();
        }

        if (type is "submit" or "button" or "image")
            return "Submit";

        return string.Empty;
    }

    private static bool IsLoginFormHeuristic(IReadOnlyList<FormInput> inputs)
    {
        var hasPassword = inputs.Any(i => i.Type == "password");
        if (!hasPassword) return false;

        var hasUsername = inputs.Any(i =>
            i.Type is "email" ||
            i.Name.Contains("user",  StringComparison.OrdinalIgnoreCase) ||
            i.Name.Contains("email", StringComparison.OrdinalIgnoreCase) ||
            i.Name.Contains("login", StringComparison.OrdinalIgnoreCase) ||
            i.Name.Contains("name",  StringComparison.OrdinalIgnoreCase) ||
            i.Type == "text");

        return hasUsername;
    }

    // ── Query-parameter extraction ────────────────────────────────────────────

    private static IReadOnlyList<string> ExtractQueryParams(HtmlDocument doc, Uri? pageUri)
    {
        var paramNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var anchor in doc.DocumentNode.SelectNodes("//a[@href]")
                               ?? Enumerable.Empty<HtmlNode>())
        {
            var href = anchor.GetAttributeValue("href", string.Empty).Trim();
            if (string.IsNullOrEmpty(href)) continue;

            // Only process same-host links (or relative links)
            if (!Uri.TryCreate(href, UriKind.RelativeOrAbsolute, out var linkUri)) continue;
            if (linkUri.IsAbsoluteUri && pageUri is not null &&
                !linkUri.Host.Equals(pageUri.Host, StringComparison.OrdinalIgnoreCase))
                continue;

            var query = linkUri.IsAbsoluteUri ? linkUri.Query : ExtractQueryString(href);
            if (string.IsNullOrEmpty(query)) continue;

            foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var name = pair.Split('=')[0].Trim();
                if (!string.IsNullOrEmpty(name))
                    paramNames.Add(name);
            }
        }

        return [.. paramNames.OrderBy(p => p, StringComparer.OrdinalIgnoreCase)];
    }

    private static string ExtractQueryString(string href)
    {
        var idx = href.IndexOf('?');
        return idx >= 0 ? href[idx..] : string.Empty;
    }

    private static string ResolveUrl(string rawUrl, Uri? baseUri)
    {
        if (string.IsNullOrWhiteSpace(rawUrl)) return rawUrl;
        if (Uri.TryCreate(rawUrl, UriKind.Absolute, out _)) return rawUrl;
        if (baseUri is not null && Uri.TryCreate(baseUri, rawUrl, out var resolved))
            return resolved.AbsoluteUri;
        return rawUrl;
    }
}
