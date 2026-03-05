using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;
using RTFMv2.Core.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Runs nuclei against a target URL and parses JSONL findings.
/// </summary>
public sealed class NucleiScannerTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 600;

    public NucleiScannerTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "nuclei-scanner-tool",
        Name: "Nuclei Scanner Tool",
        Category: "vulnerability-scanning",
        Description: "Runs nuclei templates against a target URL and returns parsed findings.",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"] = new("string", "Target URL to scan.", true),
            ["nucleiPath"] = new("string", "Path to nuclei executable (default: auto-detect/install).", false),
            ["nucleiSeverity"] = new("string", "Optional severity filter (e.g. low,medium,high,critical).", false),
            ["cookies"] = new("string", "Optional Cookie header value (name=value; name2=value2).", false),
            ["authHeader"] = new("string", "Optional Authorization header value (either full header or value).", false),
            ["extraHeadersJson"] = new("string", "Optional JSON object of extra headers to pass via -H.", false),
            ["timeoutSeconds"] = new("int", "Timeout in seconds (default: 600).", false, "600")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of nuclei findings.",
            ["findingCount"] = "Number of nuclei findings.",
            ["targetUrl"] = "Target URL scanned.",
            ["authUsed"] = "Whether scanner executed with auth headers/cookies.",
            ["cookieHeaderUsed"] = "Whether Cookie header was passed.",
            ["authHeaderUsed"] = "Whether Authorization header was passed."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "nuclei URL scan",
                "nuclei -u <url> -jsonl",
                "nuclei -u {url} -jsonl -silent -no-color -nc",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        var description = $"[DRY-RUN] Would run nuclei against '{url}'.";
        return Task.FromResult(new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run", description)],
            description,
            null,
            null,
            [],
            [],
            ["default"],
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow,
            request.CorrelationIds));
    }

    protected override async Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        if (!TryGetInput(request, "url", out var targetUrl))
            return BuildTypedFailure("MissingUrl", "Required input 'url' is missing.", string.Empty, ids, startedAt);

        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out _))
            return BuildTypedFailure("InvalidUrl", $"Input 'url' is not a valid absolute URL: {targetUrl}", string.Empty, ids, startedAt);

        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 30, 7200);
        var severityFilter = request.Inputs.TryGetValue("nucleiSeverity", out var severityRaw) &&
                             !string.IsNullOrWhiteSpace(severityRaw)
            ? severityRaw.Trim()
            : string.Empty;
        var cookieHeader = request.Inputs.TryGetValue("cookies", out var cookiesRaw) &&
                           !string.IsNullOrWhiteSpace(cookiesRaw)
            ? cookiesRaw.Trim()
            : string.Empty;
        var authHeaderInput = request.Inputs.TryGetValue("authHeader", out var authHeaderRaw) &&
                              !string.IsNullOrWhiteSpace(authHeaderRaw)
            ? authHeaderRaw.Trim()
            : string.Empty;
        var extraHeadersJson = request.Inputs.TryGetValue("extraHeadersJson", out var extraHeadersRaw) &&
                               !string.IsNullOrWhiteSpace(extraHeadersRaw)
            ? extraHeadersRaw.Trim()
            : string.Empty;

        var nucleiPath = request.Inputs.TryGetValue("nucleiPath", out var configuredPath) &&
                         !string.IsNullOrWhiteSpace(configuredPath)
            ? configuredPath.Trim()
            : string.Empty;

        if (string.IsNullOrWhiteSpace(nucleiPath))
        {
            try
            {
                nucleiPath = await NucleiInstaller.EnsureInstalledAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                nucleiPath = "nuclei";
                Logger.Warning($"NucleiScannerTool: installer check failed ({ex.Message}); falling back to '{nucleiPath}'.", ids);
            }
        }

        var requestHeaders = BuildRequestHeaders(
            cookieHeader,
            authHeaderInput,
            ParseExtraHeadersJson(extraHeadersJson),
            out var cookieHeaderUsed,
            out var authHeaderUsed);
        var authUsed = cookieHeaderUsed || authHeaderUsed;
        var args = BuildArguments(targetUrl, severityFilter, requestHeaders);
        var commandLine = $"{nucleiPath} {args}";
        var processResult = await ProcessRunner.RunAsync(
            new ProcessRunOptions(nucleiPath, args, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
            cancellationToken).ConfigureAwait(false);

        var findings = ParseFindings(processResult.CombinedOutput);
        var findingsJson = JsonSerializer.Serialize(findings);

        var evidence = new List<EvidenceArtifact>
        {
            EvidenceArtifact.FromInlineData(
                ArtifactType.Command,
                $"nuclei attempt 1: {commandLine}",
                $"CMD: {commandLine}\nEXIT: {processResult.ExitCode} | TIMEDOUT: {processResult.TimedOut}\n--- STDOUT ---\n{processResult.StdOut}\n--- STDERR ---\n{processResult.StdErr}"),
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"Nuclei findings: {targetUrl}", findingsJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["findingsJson"] = findingsJson,
            ["findingCount"] = findings.Count.ToString(),
            ["targetUrl"] = targetUrl,
            ["authUsed"] = authUsed ? "true" : "false",
            ["cookieHeaderUsed"] = cookieHeaderUsed ? "true" : "false",
            ["authHeaderUsed"] = authHeaderUsed ? "true" : "false"
        };

        var summary = findings.Count > 0
            ? $"nuclei detected {findings.Count} finding(s) on '{targetUrl}' (auth_used={authUsed})."
            : processResult.Success
                ? $"nuclei completed for '{targetUrl}' with no findings (auth_used={authUsed})."
                : $"nuclei failed for '{targetUrl}' (auth_used={authUsed}).";

        if (processResult.TimedOut)
        {
            return new ToolRunResult(
                Metadata.ToolId,
                ToolRunStatus.Timeout,
                evidence,
                processResult.CombinedOutput,
                parsedData,
                new ToolRunError("TimedOut", "nuclei timed out.", null),
                [],
                [],
                [],
                startedAt,
                DateTimeOffset.UtcNow,
                ids);
        }

        if (processResult.Success || findings.Count > 0)
            return BuildSuccess(evidence, summary, parsedData, [], [], ids, startedAt);

        return new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Failed,
            evidence,
            processResult.CombinedOutput,
            parsedData,
            new ToolRunError("NonZeroExit", "nuclei exited with a non-zero status.", FirstLineOrEmpty(processResult.StdErr)),
            [],
            [],
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            ids);
    }

    private static string BuildArguments(
        string targetUrl,
        string severityFilter,
        IReadOnlyList<string> requestHeaders)
    {
        var args = new List<string>
        {
            "-u",
            QuoteArg(targetUrl),
            "-jsonl",
            "-silent",
            "-no-color",
            "-nc"
        };

        if (!string.IsNullOrWhiteSpace(severityFilter))
        {
            args.Add("-severity");
            args.Add(QuoteArg(severityFilter));
        }

        foreach (var header in requestHeaders)
        {
            args.Add("-H");
            args.Add(QuoteArg(header));
        }

        return string.Join(" ", args);
    }

    private static IReadOnlyList<string> BuildRequestHeaders(
        string cookieHeader,
        string authHeaderInput,
        IReadOnlyList<string> extraHeaders,
        out bool cookieHeaderUsed,
        out bool authHeaderUsed)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(cookieHeader))
            headers["Cookie"] = $"Cookie: {cookieHeader.Trim()}";

        if (!string.IsNullOrWhiteSpace(authHeaderInput))
            headers["Authorization"] = NormalizeAuthorizationHeader(authHeaderInput.Trim());

        foreach (var header in extraHeaders)
        {
            var headerName = ExtractHeaderName(header);
            if (string.IsNullOrWhiteSpace(headerName))
                continue;

            headers[headerName] = header;
        }

        cookieHeaderUsed = headers.ContainsKey("Cookie");
        authHeaderUsed = headers.ContainsKey("Authorization");
        return headers.Values.ToList();
    }

    private static string NormalizeAuthorizationHeader(string input)
    {
        if (input.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
            return input;

        return $"Authorization: {input}";
    }

    private static IReadOnlyList<string> ParseExtraHeadersJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];

        try
        {
            using var doc = JsonDocument.Parse(json);
            var headers = new List<string>();

            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                foreach (var property in doc.RootElement.EnumerateObject())
                {
                    var name = property.Name.Trim();
                    if (name.Length == 0)
                        continue;

                    var value = property.Value.ValueKind == JsonValueKind.String
                        ? property.Value.GetString()
                        : property.Value.ToString();
                    if (string.IsNullOrWhiteSpace(value))
                        continue;

                    headers.Add($"{name}: {value}");
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                        continue;

                    var header = item.GetString();
                    if (string.IsNullOrWhiteSpace(header))
                        continue;
                    if (ExtractHeaderName(header) is null)
                        continue;

                    headers.Add(header.Trim());
                }
            }

            return headers;
        }
        catch
        {
            return [];
        }
    }

    private static string? ExtractHeaderName(string? headerLine)
    {
        if (string.IsNullOrWhiteSpace(headerLine))
            return null;

        var separator = headerLine.IndexOf(':');
        if (separator <= 0)
            return null;

        var name = headerLine[..separator].Trim();
        return name.Length == 0 ? null : name;
    }

    private static List<NucleiFinding> ParseFindings(string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var findings = new List<NucleiFinding>();
        foreach (var rawLine in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.Length < 2 || line[0] != '{' || line[^1] != '}')
                continue;

            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                var info = root.TryGetProperty("info", out var infoEl) ? infoEl : default;

                findings.Add(new NucleiFinding(
                    TemplateId: GetString(root, "template-id") ?? GetString(root, "template") ?? "?",
                    Name: info.ValueKind == JsonValueKind.Object
                        ? GetString(info, "name") ?? "?"
                        : "?",
                    Severity: info.ValueKind == JsonValueKind.Object
                        ? GetString(info, "severity") ?? "unknown"
                        : "unknown",
                    MatchedAt: GetString(root, "matched-at") ?? GetString(root, "host") ?? "?",
                    CurlCommand: GetString(root, "curl-command") ?? string.Empty));
            }
            catch
            {
                // Ignore non-JSONL output lines.
            }
        }

        return findings
            .GroupBy(f => $"{f.TemplateId}|{f.Name}|{f.Severity}|{f.MatchedAt}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
    }

    private static string? GetString(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out var value))
            return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : value.ToString();
    }

    private static int GetBoundedInt(ToolRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    private static string QuoteArg(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return "\"\"";
        return $"\"{input.Replace("\\", "\\\\").Replace("\"", "\\\"")}\"";
    }

    private static string FirstLineOrEmpty(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return string.Empty;

        return value
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault()?
            .Trim() ?? string.Empty;
    }

    private ToolRunResult BuildTypedFailure(
        string errorType,
        string message,
        string rawOutput,
        CorrelationIds ids,
        DateTimeOffset startedAt,
        string? likelyCause = null)
    {
        return new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Failed,
            [],
            rawOutput,
            null,
            new ToolRunError(errorType, message, likelyCause),
            [],
            [],
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            ids);
    }

    private sealed record NucleiFinding(
        string TemplateId,
        string Name,
        string Severity,
        string MatchedAt,
        string CurlCommand);
}
