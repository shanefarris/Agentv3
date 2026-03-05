using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;
using RTFMv2.Core.AI;
using RTFMv2.Core.Models;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Uses AI to perform a semantic security review of a single web page's HTML/JavaScript source.
///
/// Looks for:
/// - Exposed secrets: API keys, passwords, tokens in source code or comments
/// - Security misconfigurations: eval() usage, inline event handlers, insecure meta directives
/// - Interesting endpoints: internal API paths, server-side routes referenced in JS
/// - Hardcoded credentials or sensitive data in JS variables
///
/// Input:  "url" (the page URL for context) + "html" (the raw HTML/JS source)
/// Output: "findingsJson" (JSON array of findings), "summary"
/// </summary>
public sealed class HtmlScriptAnalysisTool : ToolBase
{
    private const int MaxHtmlChars = 8_000;

    private readonly IAiManager  _aiManager;
    private readonly AiSettings  _aiSettings;

    public HtmlScriptAnalysisTool(AuditLogger logger, ProcessRunner processRunner,
                                  IAiManager aiManager, AiSettings aiSettings)
        : base(logger, processRunner)
    {
        _aiManager  = aiManager;
        _aiSettings = aiSettings;
    }

    public override ToolMetadata Metadata => new(
        ToolId: "html-script-analysis-tool",
        Name: "HTML & Script Security Analyser",
        Category: "client-side-investigation",
        Description: "AI-driven analysis of HTML/JavaScript source for exposed secrets, " +
                     "security misconfigurations, hardcoded credentials, and interesting endpoints.",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.Passive,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"]  = new("string", "Page URL (used as context for the analysis).", true),
            ["html"] = new("string", "Raw HTML/JavaScript source of the page.", true)
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of {type, severity, detail} findings.",
            ["summary"]      = "1–2 sentence summary of the analysis."
        },
        CommandTemplates: [
            new CommandTemplate("default", "AI HTML/JS analysis", "AI prompt analysis",
                                "AI analysis of {url}", new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        var description = $"[DRY-RUN] Would send HTML/JS from '{url}' to AI for security analysis.";
        return Task.FromResult(new ToolRunResult(
            Metadata.ToolId, ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run", description)],
            description, null, null, [], [], ["default"],
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, request.CorrelationIds));
    }

    protected override async Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        if (!TryGetInput(request, "url",  out var url) ||
            !TryGetInput(request, "html", out var html))
        {
            return BuildFailure(ToolRunStatus.Failed,
                "Missing required inputs: url, html.", string.Empty, ids, startedAt);
        }

        var trimmedHtml = html.Length > MaxHtmlChars ? html[..MaxHtmlChars] : html;

        var prompt =
            $"You are a web application security analyst. Analyze this HTML/JavaScript source from URL: {url}\n\n" +
            $"Look for:\n" +
            $"- Exposed secrets (API keys, passwords, tokens in source or comments)\n" +
            $"- Security misconfigurations (eval() usage, inline event handlers, insecure meta directives)\n" +
            $"- Interesting internal endpoints or server paths referenced in the code\n" +
            $"- Hardcoded credentials or sensitive data in JS variables\n\n" +
            $"Respond ONLY with valid JSON in this exact format:\n" +
            $"{{\n" +
            $"  \"findings\": [\n" +
            $"    {{ \"type\": \"<exposed-secret|security-misconfiguration|interesting-endpoint|hardcoded-credential>\",\n" +
            $"       \"severity\": \"<high|medium|low|info>\",\n" +
            $"       \"detail\": \"<description>\" }}\n" +
            $"  ],\n" +
            $"  \"summary\": \"<1-2 sentences>\"\n" +
            $"}}\n\n" +
            $"HTML/JS source:\n{trimmedHtml}";

        Logger.Info($"HtmlScriptAnalysisTool: sending '{url}' to AI for analysis.", ids);

        try
        {
            var responses = await _aiManager.QuickPromptAsync(prompt, _aiSettings).ConfigureAwait(false);
            var rawResponse = responses.Values.FirstOrDefault() ?? string.Empty;

            var (findingsJson, summary) = ParseAiResponse(rawResponse);

            var evidence = new List<EvidenceArtifact>
            {
                EvidenceArtifact.FromInlineData(ArtifactType.ParsedData,
                    $"AI analysis: {url}", rawResponse)
            };

            var parsedData = new Dictionary<string, string>
            {
                ["findingsJson"] = findingsJson,
                ["summary"]      = summary
            };

            return BuildSuccess(
                evidence,
                $"AI analysis completed for {url}. {summary}",
                parsedData,
                [],
                [],
                ids,
                startedAt);
        }
        catch (Exception ex)
        {
            Logger.Error($"HtmlScriptAnalysisTool: AI call failed for '{url}'.", ids, ex);
            return BuildFailure(ToolRunStatus.Failed,
                $"AI analysis failed: {ex.Message}",
                string.Empty, ids, startedAt, "AiUnavailable");
        }
    }

    private static (string FindingsJson, string Summary) ParseAiResponse(string rawResponse)
    {
        if (string.IsNullOrWhiteSpace(rawResponse))
            return ("[]", "No response from AI.");

        // Extract JSON object from the response (AI may include surrounding text)
        var start = rawResponse.IndexOf('{');
        var end   = rawResponse.LastIndexOf('}');
        if (start < 0 || end <= start)
            return ("[]", "AI response did not contain valid JSON.");

        var jsonSection = rawResponse[start..(end + 1)];

        try
        {
            using var doc = JsonDocument.Parse(jsonSection);
            var root = doc.RootElement;

            var findingsJson = root.TryGetProperty("findings", out var findings)
                ? findings.GetRawText()
                : "[]";

            var summary = root.TryGetProperty("summary", out var sumEl)
                ? sumEl.GetString() ?? string.Empty
                : string.Empty;

            return (findingsJson, summary);
        }
        catch
        {
            return ("[]", "AI response JSON could not be parsed.");
        }
    }
}
