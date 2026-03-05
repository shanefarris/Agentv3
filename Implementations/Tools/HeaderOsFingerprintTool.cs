using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Passively fingerprints likely operating system and web server from collected response headers.
/// </summary>
public sealed class HeaderOsFingerprintTool : ToolBase
{
    private const string Unknown = "unknown";
    private const int DefaultMinHeaderArtifacts = 2;
    private const string HeaderArtifactsInputKey = "headerArtifactsJson";

    public HeaderOsFingerprintTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "header-os-fingerprint-tool",
        Name: "Header OS Fingerprint Tool",
        Category: "passive-fingerprinting",
        Description: "Analyzes collected HTTP response headers to infer target OS and web server.",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.Passive,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            [HeaderArtifactsInputKey] = new("string", "JSON array of collected header artifacts.", true),
            ["minHeaderArtifacts"] = new("int", "Minimum number of header artifacts required.", false, "2")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["detectedOs"] = "Detected operating system family (linux/windows/unknown).",
            ["detectedOsConfidence"] = "Confidence score (0-100) for detected OS.",
            ["detectedWebServer"] = "Detected web server (iis/apache/nginx/caddy/lighttpd/unknown).",
            ["detectedWebServerConfidence"] = "Confidence score (0-100) for detected web server.",
            ["headerArtifactsAnalysed"] = "Number of header artifacts analyzed.",
            ["responseHeadersAnalysed"] = "Number of parsed response header entries.",
            ["fingerprintJson"] = "Full JSON payload with scores and matched signals."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "Passive header fingerprint",
                "In-process heuristic analysis of collected headers",
                "analyze-header-artifacts {headerArtifactsJson}",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        var summary = "[DRY-RUN] Would analyze collected header artifacts for OS/web-server fingerprinting.";
        return Task.FromResult(new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run", summary)],
            summary,
            null,
            null,
            [],
            [],
            ["default"],
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow,
            request.CorrelationIds));
    }

    protected override Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        if (!TryGetInput(request, HeaderArtifactsInputKey, out var headerArtifactsJson))
        {
            return Task.FromResult(BuildFailure(
                ToolRunStatus.Failed,
                $"Missing required input '{HeaderArtifactsInputKey}'.",
                string.Empty,
                ids,
                startedAt));
        }

        var minHeaderArtifacts = GetBoundedInt(request, "minHeaderArtifacts", DefaultMinHeaderArtifacts, 1, 1000);
        var captures = DeserializeHeaderArtifacts(headerArtifactsJson);
        if (captures.Count < minHeaderArtifacts)
        {
            return Task.FromResult(BuildFailure(
                ToolRunStatus.Failed,
                $"Insufficient header artifacts for fingerprinting. Required at least {minHeaderArtifacts}, got {captures.Count}.",
                string.Empty,
                ids,
                startedAt,
                "Collect additional response headers before running OS detection."));
        }

        var analysis = Analyze(captures);
        var fingerprintJson = JsonSerializer.Serialize(analysis);
        var parsedData = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["detectedOs"] = analysis.DetectedOs,
            ["detectedOsConfidence"] = analysis.DetectedOsConfidence.ToString(),
            ["detectedWebServer"] = analysis.DetectedWebServer,
            ["detectedWebServerConfidence"] = analysis.DetectedWebServerConfidence.ToString(),
            ["headerArtifactsAnalysed"] = analysis.HeaderArtifactsAnalysed.ToString(),
            ["responseHeadersAnalysed"] = analysis.ResponseHeadersAnalysed.ToString(),
            ["signalsCount"] = analysis.SignalsCount.ToString(),
            ["fingerprintJson"] = fingerprintJson
        };

        var summary = $"Header fingerprinting analyzed {analysis.HeaderArtifactsAnalysed} artifact(s). " +
                      $"OS={analysis.DetectedOs} ({analysis.DetectedOsConfidence}%), " +
                      $"Server={analysis.DetectedWebServer} ({analysis.DetectedWebServerConfidence}%).";

        var evidence = new List<EvidenceArtifact>
        {
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, "Header OS/Web fingerprint", fingerprintJson),
            EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Header fingerprint summary", summary)
        };

        return Task.FromResult(BuildSuccess(
            evidence,
            summary,
            parsedData,
            [],
            ["Use detected OS/web server to prioritize OS-specific payload lists."],
            ids,
            startedAt));
    }

    private static FingerprintAnalysis Analyze(IReadOnlyList<HeaderArtifactCapture> captures)
    {
        var osScores = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["windows"] = 0,
            ["linux"] = 0
        };
        var serverScores = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["iis"] = 0,
            ["apache"] = 0,
            ["nginx"] = 0,
            ["caddy"] = 0,
            ["lighttpd"] = 0
        };

        var signals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var responseHeadersAnalysed = 0;

        foreach (var capture in captures)
        {
            var headers = ParseHeaders(capture.HeadersText);
            responseHeadersAnalysed += headers.Sum(h => h.Value.Count);

            if (headers.TryGetValue("Server", out var serverValues))
            {
                foreach (var value in serverValues)
                {
                    var lower = value.ToLowerInvariant();
                    if (lower.Contains("microsoft-iis", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "iis", 8);
                        AddScore(osScores, "windows", 7);
                        signals.Add($"Server header indicates IIS ({capture.Url}).");
                    }

                    if (lower.Contains("apache", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "apache", 6);
                        signals.Add($"Server header indicates Apache ({capture.Url}).");
                    }

                    if (lower.Contains("nginx", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "nginx", 6);
                        signals.Add($"Server header indicates Nginx ({capture.Url}).");
                    }

                    if (lower.Contains("caddy", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "caddy", 6);
                        signals.Add($"Server header indicates Caddy ({capture.Url}).");
                    }

                    if (lower.Contains("lighttpd", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "lighttpd", 6);
                        signals.Add($"Server header indicates lighttpd ({capture.Url}).");
                    }

                    if (ContainsAny(lower, "linux", "ubuntu", "debian", "centos", "red hat", "fedora", "alpine", "unix"))
                    {
                        AddScore(osScores, "linux", 3);
                        signals.Add($"Server header contains Linux/Unix token ({capture.Url}).");
                    }

                    if (ContainsAny(lower, "windows", "win32"))
                    {
                        AddScore(osScores, "windows", 4);
                        signals.Add($"Server header contains Windows token ({capture.Url}).");
                    }
                }
            }

            if (headers.TryGetValue("X-Powered-By", out var poweredByValues))
            {
                foreach (var value in poweredByValues)
                {
                    var lower = value.ToLowerInvariant();
                    if (lower.Contains("asp.net", StringComparison.Ordinal))
                    {
                        AddScore(osScores, "windows", 5);
                        AddScore(serverScores, "iis", 4);
                        signals.Add($"X-Powered-By indicates ASP.NET ({capture.Url}).");
                    }

                    if (lower.Contains("php", StringComparison.Ordinal))
                    {
                        AddScore(osScores, "linux", 1);
                        signals.Add($"X-Powered-By indicates PHP ({capture.Url}).");
                    }
                }
            }

            if (headers.ContainsKey("X-AspNet-Version") || headers.ContainsKey("X-AspNetMvc-Version"))
            {
                AddScore(osScores, "windows", 6);
                AddScore(serverScores, "iis", 5);
                signals.Add($"ASP.NET version header(s) present ({capture.Url}).");
            }

            if (headers.ContainsKey("X-IISNode-Version"))
            {
                AddScore(osScores, "windows", 4);
                AddScore(serverScores, "iis", 4);
                signals.Add($"X-IISNode-Version header present ({capture.Url}).");
            }

            if (headers.TryGetValue("Via", out var viaValues))
            {
                foreach (var value in viaValues)
                {
                    var lower = value.ToLowerInvariant();
                    if (lower.Contains("iis", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "iis", 3);
                        AddScore(osScores, "windows", 2);
                        signals.Add($"Via header indicates IIS ({capture.Url}).");
                    }
                    else if (lower.Contains("apache", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "apache", 3);
                        signals.Add($"Via header indicates Apache ({capture.Url}).");
                    }
                    else if (lower.Contains("nginx", StringComparison.Ordinal))
                    {
                        AddScore(serverScores, "nginx", 3);
                        signals.Add($"Via header indicates Nginx ({capture.Url}).");
                    }
                }
            }
        }

        var (detectedOs, detectedOsConfidence) = SelectTop(osScores);
        var (detectedWebServer, detectedWebServerConfidence) = SelectTop(serverScores);

        return new FingerprintAnalysis(
            detectedOs,
            detectedOsConfidence,
            detectedWebServer,
            detectedWebServerConfidence,
            captures.Count,
            responseHeadersAnalysed,
            signals.Count,
            signals.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList(),
            new Dictionary<string, int>(osScores, StringComparer.OrdinalIgnoreCase),
            new Dictionary<string, int>(serverScores, StringComparer.OrdinalIgnoreCase));
    }

    private static Dictionary<string, List<string>> ParseHeaders(string headersText)
    {
        var headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(headersText))
            return headers;

        var content = headersText;
        var responseMarkerIndex = content.IndexOf("[response]", StringComparison.OrdinalIgnoreCase);
        if (responseMarkerIndex >= 0)
            content = content[(responseMarkerIndex + "[response]".Length)..];

        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
                continue;

            if (line.StartsWith("[", StringComparison.Ordinal))
                continue;

            if (line.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                continue;

            var separator = line.IndexOf(':');
            if (separator <= 0)
                continue;

            var name = line[..separator].Trim();
            var value = line[(separator + 1)..].Trim();
            if (name.Length == 0)
                continue;

            if (!headers.TryGetValue(name, out var values))
            {
                values = [];
                headers[name] = values;
            }

            values.Add(value);
        }

        return headers;
    }

    private static List<HeaderArtifactCapture> DeserializeHeaderArtifacts(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return [];

            var captures = new List<HeaderArtifactCapture>();
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                    continue;

                var url = GetJsonString(item, "Url") ?? GetJsonString(item, "url") ?? string.Empty;
                var headersText = GetJsonString(item, "HeadersText") ?? GetJsonString(item, "headersText") ?? string.Empty;
                if (string.IsNullOrWhiteSpace(headersText))
                    continue;

                captures.Add(new HeaderArtifactCapture(url, headersText));
            }

            return captures;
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

    private static bool ContainsAny(string value, params string[] tokens) =>
        tokens.Any(token => value.Contains(token, StringComparison.Ordinal));

    private static void AddScore(IDictionary<string, int> scores, string key, int points)
    {
        if (!scores.ContainsKey(key))
            scores[key] = 0;
        scores[key] += points;
    }

    private static (string Value, int Confidence) SelectTop(IReadOnlyDictionary<string, int> scores)
    {
        if (scores.Count == 0)
            return (Unknown, 0);

        var bestScore = scores.Max(kvp => kvp.Value);
        if (bestScore <= 0)
            return (Unknown, 0);

        var bestKeys = scores
            .Where(kvp => kvp.Value == bestScore)
            .Select(kvp => kvp.Key)
            .OrderBy(k => k, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (bestKeys.Count != 1)
            return (Unknown, 50);

        var total = scores.Sum(kvp => Math.Max(0, kvp.Value));
        var confidence = total <= 0
            ? 0
            : (int)Math.Round((double)bestScore / total * 100, MidpointRounding.AwayFromZero);

        return (bestKeys[0], Math.Clamp(confidence, 0, 100));
    }

    private static int GetBoundedInt(ToolRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    private sealed record HeaderArtifactCapture(string Url, string HeadersText);

    private sealed record FingerprintAnalysis(
        string DetectedOs,
        int DetectedOsConfidence,
        string DetectedWebServer,
        int DetectedWebServerConfidence,
        int HeaderArtifactsAnalysed,
        int ResponseHeadersAnalysed,
        int SignalsCount,
        IReadOnlyList<string> Signals,
        IReadOnlyDictionary<string, int> OsScores,
        IReadOnlyDictionary<string, int> WebServerScores);
}
