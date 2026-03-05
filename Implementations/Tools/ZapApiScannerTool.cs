using System.Text;
using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;
using RTFMv2.Core.Integration;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Runs OWASP ZAP spider + active scan via REST API.
/// </summary>
public sealed class ZapApiScannerTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 900;
    private const int PollIntervalMs = 2000;

    public ZapApiScannerTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "zap-api-scanner-tool",
        Name: "ZAP API Scanner Tool",
        Category: "vulnerability-scanning",
        Description: "Runs OWASP ZAP spider and active scan through the ZAP REST API.",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"] = new("string", "Target URL to scan.", true),
            ["zapUrl"] = new("string", "ZAP API base URL (e.g. http://localhost:8080).", true),
            ["zapApiKey"] = new("string", "ZAP API key.", true),
            ["cookies"] = new("string", "Optional Cookie header value.", false),
            ["authHeader"] = new("string", "Optional Authorization header value.", false),
            ["extraHeadersJson"] = new("string", "Optional JSON object of additional headers to replay.", false),
            ["timeoutSeconds"] = new("int", "Overall timeout in seconds (default: 900).", false, "900")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of ZAP alerts.",
            ["findingCount"] = "Number of ZAP alerts.",
            ["targetUrl"] = "Target URL scanned.",
            ["zapUrl"] = "ZAP API URL used.",
            ["authUsed"] = "Whether auth headers/cookies were applied via ZAP replacer.",
            ["cookieHeaderUsed"] = "Whether Cookie header was applied.",
            ["authHeaderUsed"] = "Whether Authorization header was applied.",
            ["extraHeaderCount"] = "Count of additional replay headers applied."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "ZAP API scan",
                "ZAP API: spider + active scan + alerts",
                "GET {zapUrl}/JSON/spider/action/scan/ ...",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        TryGetInput(request, "zapUrl", out var zapUrl);
        var description = $"[DRY-RUN] Would run ZAP API scan for '{url}' using '{zapUrl}'.";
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
        if (!TryGetInput(request, "zapUrl", out var zapUrl))
            return BuildTypedFailure("MissingZapUrl", "Required input 'zapUrl' is missing.", string.Empty, ids, startedAt);
        if (!TryGetInput(request, "zapApiKey", out var zapApiKey))
            return BuildTypedFailure("MissingZapApiKey", "Required input 'zapApiKey' is missing.", string.Empty, ids, startedAt);

        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out _))
            return BuildTypedFailure("InvalidUrl", $"Input 'url' is not a valid absolute URL: {targetUrl}", string.Empty, ids, startedAt);
        if (!Uri.TryCreate(zapUrl, UriKind.Absolute, out _))
            return BuildTypedFailure("InvalidZapUrl", $"Input 'zapUrl' is not a valid absolute URL: {zapUrl}", string.Empty, ids, startedAt);

        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 30, 7200);
        var cookieHeader = request.Inputs.TryGetValue("cookies", out var cookieHeaderRaw) ? cookieHeaderRaw?.Trim() : string.Empty;
        var authHeader = request.Inputs.TryGetValue("authHeader", out var authHeaderRaw) ? NormalizeAuthorizationHeader(authHeaderRaw) : string.Empty;
        var extraHeadersJson = request.Inputs.TryGetValue("extraHeadersJson", out var extraHeadersJsonRaw) ? extraHeadersJsonRaw : string.Empty;

        var headerOverrides = BuildHeaderOverrides(
            cookieHeader ?? string.Empty,
            authHeader ?? string.Empty,
            extraHeadersJson,
            out var cookieHeaderUsed,
            out var authHeaderUsed,
            out var extraHeaderCount);
        var authUsed = cookieHeaderUsed || authHeaderUsed || extraHeaderCount > 0;

        var rawOutput = new StringBuilder();
        var findings = new List<ZapFinding>();
        var replacerRules = new List<string>();
        var authConfigured = false;

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

            using var zapClient = new ZapApiClient(zapUrl, zapApiKey);

            rawOutput.AppendLine($"ZAP URL: {zapUrl}");
            rawOutput.AppendLine($"Target URL: {targetUrl}");

            var connected = await zapClient.TestConnectionAsync().ConfigureAwait(false);
            if (!connected)
            {
                rawOutput.AppendLine("Connection test failed.");
                return BuildTypedFailure("ZapConnectionFailed", "Could not connect to ZAP API.", rawOutput.ToString(), ids, startedAt);
            }

            var version = await zapClient.GetZapVersionAsync().ConfigureAwait(false);
            rawOutput.AppendLine($"Connected to ZAP version: {version}");
            rawOutput.AppendLine($"Auth context requested: {authUsed} (cookie={cookieHeaderUsed}, authorization={authHeaderUsed}, extraHeaders={extraHeaderCount}).");

            if (headerOverrides.Count > 0)
            {
                foreach (var header in headerOverrides)
                {
                    var ruleDescription = $"rtfm-auth-{Guid.NewGuid():N}-{header.Key.ToLowerInvariant()}";
                    await zapClient.AddOrReplaceRequestHeaderRuleAsync(ruleDescription, header.Key, header.Value).ConfigureAwait(false);
                    replacerRules.Add(ruleDescription);
                    rawOutput.AppendLine($"Applied replacer header rule: {header.Key}");
                }

                authConfigured = true;
            }
            else
            {
                rawOutput.AppendLine("No auth/header replacer rules applied.");
            }

            var spiderId = await zapClient.StartSpiderAsync(targetUrl).ConfigureAwait(false);
            rawOutput.AppendLine($"Spider scan started. scanId={spiderId}");
            await WaitForCompletionAsync(
                getProgressAsync: () => zapClient.GetSpiderProgressAsync(spiderId),
                stageName: "spider",
                timeout: TimeSpan.FromSeconds(timeoutSeconds),
                rawOutput,
                timeoutCts.Token).ConfigureAwait(false);

            var activeScanId = await zapClient.StartActiveScanAsync(targetUrl).ConfigureAwait(false);
            rawOutput.AppendLine($"Active scan started. scanId={activeScanId}");
            await WaitForCompletionAsync(
                getProgressAsync: () => zapClient.GetActiveScanProgressAsync(activeScanId),
                stageName: "active-scan",
                timeout: TimeSpan.FromSeconds(timeoutSeconds),
                rawOutput,
                timeoutCts.Token).ConfigureAwait(false);

            var alerts = await zapClient.GetAlertsAsync(targetUrl).ConfigureAwait(false);
            foreach (var alert in alerts)
            {
                findings.Add(new ZapFinding(
                    Name: string.IsNullOrWhiteSpace(alert.Name) ? alert.Alert : alert.Name,
                    Risk: alert.RiskDescription,
                    Confidence: alert.ConfidenceDescription,
                    Url: alert.Url,
                    Parameter: alert.Param,
                    Attack: alert.Attack,
                    CweId: alert.CweId,
                    PluginId: alert.PluginId));
            }

            findings = findings
                .GroupBy(f => $"{f.Name}|{f.Url}|{f.Parameter}|{f.Attack}|{f.PluginId}", StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .ToList();

            rawOutput.AppendLine($"Collected alerts: {findings.Count}");

            var findingsJson = JsonSerializer.Serialize(findings);
            var evidence = new List<EvidenceArtifact>
            {
                EvidenceArtifact.FromInlineData(
                    ArtifactType.Command,
                    $"zap-api attempt 1: {zapUrl} (spider+active scan)",
                    rawOutput.ToString().TrimEnd()),
                EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"ZAP findings: {targetUrl}", findingsJson)
            };

            var parsedData = new Dictionary<string, string>
            {
                ["findingsJson"] = findingsJson,
                ["findingCount"] = findings.Count.ToString(),
                ["targetUrl"] = targetUrl,
                ["zapUrl"] = zapUrl,
                ["authUsed"] = authUsed.ToString().ToLowerInvariant(),
                ["cookieHeaderUsed"] = cookieHeaderUsed.ToString().ToLowerInvariant(),
                ["authHeaderUsed"] = authHeaderUsed.ToString().ToLowerInvariant(),
                ["extraHeaderCount"] = extraHeaderCount.ToString()
            };

            var summary = findings.Count > 0
                ? $"ZAP detected {findings.Count} alert(s) on '{targetUrl}' (auth_used={authConfigured})."
                : $"ZAP scan completed for '{targetUrl}' with no alerts (auth_used={authConfigured}).";

            return BuildSuccess(evidence, summary, parsedData, [], [], ids, startedAt);
        }
        catch (OperationCanceledException)
        {
            rawOutput.AppendLine("ZAP API scan timed out.");

            var findingsJson = JsonSerializer.Serialize(findings);
            var evidence = new List<EvidenceArtifact>
            {
                EvidenceArtifact.FromInlineData(
                    ArtifactType.Command,
                    $"zap-api attempt 1: {zapUrl} (spider+active scan)",
                    rawOutput.ToString().TrimEnd()),
                EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"ZAP findings: {targetUrl}", findingsJson)
            };

            var parsedData = new Dictionary<string, string>
            {
                ["findingsJson"] = findingsJson,
                ["findingCount"] = findings.Count.ToString(),
                ["targetUrl"] = targetUrl,
                ["zapUrl"] = zapUrl,
                ["authUsed"] = authUsed.ToString().ToLowerInvariant(),
                ["cookieHeaderUsed"] = cookieHeaderUsed.ToString().ToLowerInvariant(),
                ["authHeaderUsed"] = authHeaderUsed.ToString().ToLowerInvariant(),
                ["extraHeaderCount"] = extraHeaderCount.ToString()
            };

            return new ToolRunResult(
                Metadata.ToolId,
                ToolRunStatus.Timeout,
                evidence,
                rawOutput.ToString().TrimEnd(),
                parsedData,
                new ToolRunError("TimedOut", "ZAP API scan timed out.", null),
                [],
                [],
                [],
                startedAt,
                DateTimeOffset.UtcNow,
                ids);
        }
        catch (Exception ex)
        {
            rawOutput.AppendLine($"ZAP API scan failed: {ex.Message}");

            var findingsJson = JsonSerializer.Serialize(findings);
            var evidence = new List<EvidenceArtifact>
            {
                EvidenceArtifact.FromInlineData(
                    ArtifactType.Command,
                    $"zap-api attempt 1: {zapUrl} (spider+active scan)",
                    rawOutput.ToString().TrimEnd()),
                EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"ZAP findings: {targetUrl}", findingsJson)
            };

            var parsedData = new Dictionary<string, string>
            {
                ["findingsJson"] = findingsJson,
                ["findingCount"] = findings.Count.ToString(),
                ["targetUrl"] = targetUrl,
                ["zapUrl"] = zapUrl,
                ["authUsed"] = authUsed.ToString().ToLowerInvariant(),
                ["cookieHeaderUsed"] = cookieHeaderUsed.ToString().ToLowerInvariant(),
                ["authHeaderUsed"] = authHeaderUsed.ToString().ToLowerInvariant(),
                ["extraHeaderCount"] = extraHeaderCount.ToString()
            };

            return new ToolRunResult(
                Metadata.ToolId,
                ToolRunStatus.Failed,
                evidence,
                rawOutput.ToString().TrimEnd(),
                parsedData,
                new ToolRunError("ExecutionError", ex.Message, ex.InnerException?.Message),
                [],
                [],
                [],
                startedAt,
                DateTimeOffset.UtcNow,
                ids);
        }
        finally
        {
            if (replacerRules.Count > 0)
            {
                try
                {
                    using var cleanupClient = new ZapApiClient(zapUrl, zapApiKey);
                    foreach (var ruleDescription in replacerRules)
                    {
                        try
                        {
                            await cleanupClient.RemoveReplacerRuleAsync(ruleDescription).ConfigureAwait(false);
                            rawOutput.AppendLine($"Removed replacer rule: {ruleDescription}");
                        }
                        catch (Exception ex)
                        {
                            rawOutput.AppendLine($"Warning: failed to remove replacer rule '{ruleDescription}': {ex.Message}");
                        }
                    }
                }
                catch
                {
                    // Best-effort cleanup only.
                }
            }
        }
    }

    private static async Task WaitForCompletionAsync(
        Func<Task<int>> getProgressAsync,
        string stageName,
        TimeSpan timeout,
        StringBuilder rawOutput,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var lastLoggedProgress = -1;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var progress = await getProgressAsync().ConfigureAwait(false);
            progress = Math.Clamp(progress, 0, 100);

            if (progress != lastLoggedProgress)
            {
                rawOutput.AppendLine($"{stageName} progress: {progress}%");
                lastLoggedProgress = progress;
            }

            if (progress >= 100)
                return;

            if (DateTimeOffset.UtcNow - startedAt > timeout)
                throw new OperationCanceledException($"ZAP {stageName} timed out.");

            await Task.Delay(PollIntervalMs, cancellationToken).ConfigureAwait(false);
        }
    }

    private static int GetBoundedInt(ToolRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    private static Dictionary<string, string> BuildHeaderOverrides(
        string cookieHeader,
        string authHeader,
        string? extraHeadersJson,
        out bool cookieHeaderUsed,
        out bool authHeaderUsed,
        out int extraHeaderCount)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        cookieHeaderUsed = false;
        authHeaderUsed = false;
        extraHeaderCount = 0;

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            headers["Cookie"] = cookieHeader.Trim();
            cookieHeaderUsed = true;
        }

        if (!string.IsNullOrWhiteSpace(authHeader))
        {
            headers["Authorization"] = authHeader.Trim();
            authHeaderUsed = true;
        }

        foreach (var header in ParseExtraHeaders(extraHeadersJson))
        {
            if (header.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
                cookieHeaderUsed = true;
            else if (header.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                authHeaderUsed = true;
            else
                extraHeaderCount++;

            headers[header.Key] = header.Value;
        }

        return headers;
    }

    private static Dictionary<string, string> ParseExtraHeaders(string? extraHeadersJson)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(extraHeadersJson))
            return headers;

        try
        {
            using var doc = JsonDocument.Parse(extraHeadersJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return headers;

            foreach (var property in doc.RootElement.EnumerateObject())
            {
                var headerName = property.Name.Trim();
                if (string.IsNullOrWhiteSpace(headerName))
                    continue;

                var headerValue = property.Value.GetString();
                if (string.IsNullOrWhiteSpace(headerValue))
                    continue;

                if (headerName.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                    headers[headerName] = NormalizeAuthorizationHeader(headerValue);
                else
                    headers[headerName] = headerValue.Trim();
            }
        }
        catch
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        return headers;
    }

    private static string NormalizeAuthorizationHeader(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var trimmed = input.Trim();
        return trimmed.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)
            ? trimmed["Authorization:".Length..].Trim()
            : trimmed;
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

    private sealed record ZapFinding(
        string Name,
        string Risk,
        string Confidence,
        string Url,
        string Parameter,
        string Attack,
        string CweId,
        string PluginId);
}
