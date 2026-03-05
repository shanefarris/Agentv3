using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Pattern-based scanner that detects JavaScript library names and versions from
/// &lt;script src&gt; attributes and inline JS content using regex.
/// Flags libraries with known outdated or deprecated versions.
///
/// No network requests or AI required — purely static analysis of the HTML source.
///
/// Input:  "url" (page URL for context) + "html" (page HTML/JS source)
/// Output: "dependenciesJson" (array of {library, version, isOutdated, notes}),
///         "outdatedCount", "summary"
/// </summary>
public sealed class JsDependencyScannerTool : ToolBase
{
    public JsDependencyScannerTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "js-dependency-scanner-tool",
        Name: "JavaScript Dependency Scanner",
        Category: "client-side-investigation",
        Description: "Detects JavaScript library versions from script tags and inline JS. " +
                     "Flags outdated or deprecated libraries.",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.Passive,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"]  = new("string", "Page URL (used for context).", true),
            ["html"] = new("string", "Raw HTML/JavaScript source of the page.", true)
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["dependenciesJson"] = "JSON array of detected libraries with version and outdated flag.",
            ["outdatedCount"]    = "Number of outdated/deprecated libraries found.",
            ["summary"]          = "Summary of detected libraries."
        },
        CommandTemplates: [
            new CommandTemplate("default", "JS dependency scan", "Regex-based static analysis",
                                "scan {url}", new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        var description = $"[DRY-RUN] Would scan HTML from '{url}' for JavaScript library versions.";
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

        Logger.Info($"JsDependencyScannerTool: scanning '{url}' for JS dependencies.", ids);

        var detected = ScanForDependencies(html);
        var outdatedCount = detected.Count(d => d.IsOutdated);

        var dependenciesJson = JsonSerializer.Serialize(detected);
        var summary = detected.Count == 0
            ? "No known JavaScript libraries detected."
            : $"Detected {detected.Count} library version(s); {outdatedCount} outdated.";

        var evidence = new List<EvidenceArtifact>
        {
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData,
                $"JS dependencies: {url}", dependenciesJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["dependenciesJson"] = dependenciesJson,
            ["outdatedCount"]    = outdatedCount.ToString(),
            ["summary"]          = summary
        };

        return Task.FromResult(BuildSuccess(
            evidence,
            $"JS dependency scan completed for {url}. {summary}",
            parsedData,
            [],
            [],
            ids,
            startedAt));
    }

    // ── Detection rules ─────────────────────────────────────────────────────

    private sealed record DetectedDependency(
        string Library,
        string Version,
        bool   IsOutdated,
        string Notes);

    private static IReadOnlyList<DetectedDependency> ScanForDependencies(string html)
    {
        var found = new Dictionary<string, DetectedDependency>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in Rules)
        {
            foreach (Match m in rule.Pattern.Matches(html))
            {
                var version = m.Groups["version"].Value;
                if (string.IsNullOrWhiteSpace(version)) continue;

                var key = rule.Library;
                if (found.ContainsKey(key)) continue; // First match wins

                var isOutdated = rule.IsOutdated(version);
                var notes      = isOutdated ? rule.OutdatedNote : string.Empty;
                found[key] = new DetectedDependency(rule.Library, version, isOutdated, notes);
            }
        }

        return [.. found.Values];
    }

    private sealed record DetectionRule(
        string Library,
        Regex  Pattern,
        Func<string, bool> IsOutdated,
        string OutdatedNote);

    private static readonly IReadOnlyList<DetectionRule> Rules =
    [
        new("jQuery",
            new Regex(@"jquery[-.](?<version>\d+\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            v => IsVersionBelow(v, 3, 7),
            "jQuery < 3.7 has known XSS vulnerabilities (CVE-2019-11358, etc.)"),

        new("Bootstrap",
            new Regex(@"bootstrap[-@/](?<version>\d+\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            v => IsVersionBelow(v, 5, 0),
            "Bootstrap < 5.0 includes deprecated jQuery dependency and known XSS issues"),

        new("AngularJS",
            new Regex(@"angular[-@/](?<version>1\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            _ => true,
            "AngularJS (1.x) reached end-of-life December 2021"),

        new("Angular",
            new Regex(@"@angular/core@(?<version>\d+\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            v => IsVersionBelow(v, 17, 0),
            "Angular < 17 is no longer actively maintained"),

        new("React",
            new Regex(@"react[@/-](?<version>\d+\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            v => IsVersionBelow(v, 18, 0),
            "React < 18 lacks concurrent rendering security improvements"),

        new("Lodash",
            new Regex(@"lodash[-@/](?<version>\d+\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            v => IsVersionBelow(v, 4, 17, 21),
            "Lodash < 4.17.21 has prototype pollution vulnerabilities (CVE-2020-8203)"),

        new("Moment.js",
            new Regex(@"moment[-@/](?<version>\d+\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            _ => true,
            "Moment.js is deprecated; no security patches will be issued"),

        new("Underscore.js",
            new Regex(@"underscore[-@/](?<version>\d+\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            v => IsVersionBelow(v, 1, 13, 2),
            "Underscore < 1.13.2 has prototype pollution vulnerabilities"),

        new("Vue.js",
            new Regex(@"vue[-@/](?<version>2\.\d+[\.\d]*)", RegexOptions.IgnoreCase),
            _ => true,
            "Vue 2 reached end-of-life December 2023"),

        new("Prototype.js",
            new Regex(@"prototype[-.](?<version>\d+\.\d+[\.\d]*)\.js", RegexOptions.IgnoreCase),
            _ => true,
            "Prototype.js is unmaintained and has multiple known vulnerabilities"),
    ];

    private static bool IsVersionBelow(string version, int majorMin, int minorMin, int patchMin = 0)
    {
        var parts = version.Split('.');
        if (!int.TryParse(parts.ElementAtOrDefault(0), out var major)) return false;
        if (!int.TryParse(parts.ElementAtOrDefault(1), out var minor)) minor = 0;
        if (!int.TryParse(parts.ElementAtOrDefault(2), out var patch)) patch = 0;

        if (major != majorMin) return major < majorMin;
        if (minor != minorMin) return minor < minorMin;
        return patch < patchMin;
    }
}
