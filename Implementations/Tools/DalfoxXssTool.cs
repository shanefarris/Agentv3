using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;
using RTFMv2.Core.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Runs dalfox against a single discovered parameter target.
/// </summary>
public sealed class DalfoxXssTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 180;
    private const string InjectionPlaceholder = "INJECT_HERE";
    private static readonly SemaphoreSlim WslResolveLock = new(1, 1);
    private static bool _wslResolveAttempted;
    private static string? _cachedWslDalfoxPath;

    private static readonly Regex PocLineRegex = new(
        @"\[POC\]\[(?<type>[^\]]+)\]\[(?<method>[^\]]+)\]\s+(?<url>\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex TriggeredPayloadRegex = new(
        @"^\[(?<type>[A-Z])\]\s+Triggered XSS Payload:\s*(?<payload>.+)$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public DalfoxXssTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "dalfox-xss-tool",
        Name: "Dalfox XSS Tool",
        Category: "xss-testing",
        Description: "Tests a single parameter target with dalfox for reflected and verified XSS.",
        SupportedPlatforms: ["Windows (WSL)", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"] = new("string", "URL template to test (INJECT_HERE is replaced with a baseline value).", true),
            ["parameterName"] = new("string", "Parameter name to test.", true),
            ["httpMethod"] = new("string", "HTTP method (GET, POST, PUT, PATCH, DELETE).", false, "GET"),
            ["bodyTemplate"] = new("string", "Optional body template for non-GET requests.", false),
            ["cookies"] = new("string", "Cookie header value.", false),
            ["authHeader"] = new("string", "Optional Authorization header value.", false),
            ["blindCallback"] = new("string", "Optional blind XSS callback URL.", false),
            ["dalfoxPath"] = new("string", "dalfox executable path (default: dalfox).", false, "dalfox"),
            ["timeoutSeconds"] = new("int", "Timeout per dalfox invocation in seconds (default: 180).", false, "180")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of XSS findings for this parameter.",
            ["findingCount"] = "Number of XSS findings detected.",
            ["attemptCount"] = "Number of dalfox command attempts.",
            ["targetParameter"] = "Parameter tested.",
            ["targetUrl"] = "URL tested."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "dalfox parameter xss test",
                "dalfox url <url> -p <parameter>",
                "dalfox url {url} -p {parameterName} --skip-mining-all --skip-bav --format jsonl",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        TryGetInput(request, "parameterName", out var parameterName);
        var description = $"[DRY-RUN] Would run dalfox against '{url}' parameter '{parameterName}'.";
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

        if (!TryGetInput(request, "url", out var urlTemplate))
            return BuildTypedFailure("MissingUrl", "Required input 'url' is missing.", string.Empty, ids, startedAt);
        if (!TryGetInput(request, "parameterName", out var parameterName))
            return BuildTypedFailure("MissingParameter", "Required input 'parameterName' is missing.", string.Empty, ids, startedAt);

        var method = request.Inputs.TryGetValue("httpMethod", out var methodRaw) && !string.IsNullOrWhiteSpace(methodRaw)
            ? methodRaw.Trim().ToUpperInvariant()
            : "GET";
        var bodyTemplate = request.Inputs.TryGetValue("bodyTemplate", out var bodyRaw) ? bodyRaw : string.Empty;
        var cookieHeader = request.Inputs.TryGetValue("cookies", out var cookiesRaw) ? cookiesRaw : string.Empty;
        var authHeader = request.Inputs.TryGetValue("authHeader", out var authHeaderRaw) ? authHeaderRaw : string.Empty;
        var blindCallback = request.Inputs.TryGetValue("blindCallback", out var blindRaw) ? blindRaw : string.Empty;
        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 20, 1800);

        var runViaWsl = OperatingSystem.IsWindows();
        var dalfoxPath = request.Inputs.TryGetValue("dalfoxPath", out var dalfoxPathRaw) &&
                         !string.IsNullOrWhiteSpace(dalfoxPathRaw)
            ? dalfoxPathRaw.Trim()
            : "dalfox";

        if (runViaWsl && !request.Inputs.ContainsKey("dalfoxPath"))
        {
            dalfoxPath = await ResolveWslDalfoxPathAsync(cancellationToken).ConfigureAwait(false);
        }
        else if (!runViaWsl && !request.Inputs.ContainsKey("dalfoxPath"))
        {
            try
            {
                dalfoxPath = await DalfoxInstaller.EnsureInstalledAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Logger.Warning($"DalfoxXssTool: installer check failed ({ex.Message}); falling back to '{dalfoxPath}'.", ids);
            }
        }

        var targetUrl = NormalizeTargetUrl(urlTemplate);
        var requestBody = NormalizeBodyTemplate(bodyTemplate);
        var args = BuildArguments(targetUrl, parameterName, method, requestBody, cookieHeader, authHeader, blindCallback);
        var (executable, executableArgs, commandLine) = BuildExecution(runViaWsl, dalfoxPath, args);

        var processResult = await ProcessRunner.RunAsync(
            new ProcessRunOptions(executable, executableArgs, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
            cancellationToken).ConfigureAwait(false);

        var findings = ParseFindings(targetUrl, method, parameterName, processResult.CombinedOutput)
            .GroupBy(f => $"{f.EndpointUrl}|{f.HttpMethod}|{f.ParameterName}|{f.Payload}|{f.PocUrl}|{f.FindingType}",
                StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        var commandArtifact = EvidenceArtifact.FromInlineData(
            ArtifactType.Command,
            $"dalfox attempt 1: {commandLine}",
            $"CMD: {commandLine}\nEXIT: {processResult.ExitCode} | TIMEDOUT: {processResult.TimedOut}\n--- STDOUT ---\n{processResult.StdOut}\n--- STDERR ---\n{processResult.StdErr}");

        var findingsJson = JsonSerializer.Serialize(findings);
        var evidence = new List<EvidenceArtifact>
        {
            commandArtifact,
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"XSS findings: {parameterName}", findingsJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["findingsJson"] = findingsJson,
            ["findingCount"] = findings.Count.ToString(),
            ["attemptCount"] = "1",
            ["targetParameter"] = parameterName,
            ["targetUrl"] = targetUrl
        };

        var summary = findings.Count > 0
            ? $"dalfox detected {findings.Count} XSS finding(s) for parameter '{parameterName}'."
            : processResult.Success
                ? $"dalfox tested parameter '{parameterName}' with no XSS findings."
                : $"dalfox failed for parameter '{parameterName}'.";

        if (processResult.TimedOut)
        {
            return new ToolRunResult(
                Metadata.ToolId,
                ToolRunStatus.Timeout,
                evidence,
                processResult.CombinedOutput,
                parsedData,
                new ToolRunError("TimedOut", "dalfox timed out.", null),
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
            new ToolRunError("NonZeroExit", "dalfox exited with a non-zero status.", FirstLineOrEmpty(processResult.StdErr)),
            [],
            [],
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            ids);
    }

    private static string NormalizeTargetUrl(string urlTemplate) =>
        urlTemplate.Replace(InjectionPlaceholder, Uri.EscapeDataString("1"), StringComparison.Ordinal);

    private static string NormalizeBodyTemplate(string bodyTemplate)
    {
        if (string.IsNullOrWhiteSpace(bodyTemplate))
            return string.Empty;
        return bodyTemplate.Replace(InjectionPlaceholder, Uri.EscapeDataString("1"), StringComparison.Ordinal);
    }

    private static string BuildArguments(
        string targetUrl,
        string parameterName,
        string method,
        string bodyTemplate,
        string cookieHeader,
        string authHeader,
        string blindCallback)
    {
        var args = new List<string>
        {
            "url",
            QuoteArg(targetUrl),
            "-p",
            QuoteArg(parameterName),
            "--skip-mining-all",
            "--skip-bav",
            "--format",
            "jsonl",
            "--no-color",
            "--no-spinner"
        };

        if (!string.IsNullOrWhiteSpace(bodyTemplate) &&
            method is "POST" or "PUT" or "PATCH" or "DELETE")
        {
            args.Add("-X");
            args.Add(method);
            args.Add("-d");
            args.Add(QuoteArg(bodyTemplate));
        }

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            args.Add("-C");
            args.Add(QuoteArg(cookieHeader));
        }
        if (!string.IsNullOrWhiteSpace(authHeader))
        {
            args.Add("--header");
            args.Add(QuoteArg($"Authorization: {NormalizeAuthorizationHeader(authHeader)}"));
        }

        if (!string.IsNullOrWhiteSpace(blindCallback))
        {
            args.Add("-b");
            args.Add(QuoteArg(blindCallback));
        }

        return string.Join(" ", args);
    }

    private static string NormalizeAuthorizationHeader(string input)
    {
        var trimmed = input.Trim();
        return trimmed.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)
            ? trimmed["Authorization:".Length..].Trim()
            : trimmed;
    }

    private static (string Executable, string Arguments, string CommandLine) BuildExecution(
        bool runViaWsl,
        string dalfoxPath,
        string toolArgs)
    {
        if (runViaWsl)
        {
            var args = $"-d kali-linux -u root -- {QuoteArg(dalfoxPath)} {toolArgs}";
            return ("wsl.exe", args, $"wsl.exe {args}");
        }

        return (dalfoxPath, toolArgs, $"{dalfoxPath} {toolArgs}");
    }

    private static List<XssFinding> ParseFindings(
        string endpointUrl,
        string method,
        string parameterName,
        string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var findings = new List<XssFinding>();
        findings.AddRange(ParseJsonlFindings(endpointUrl, method, parameterName, output));
        findings.AddRange(ParsePocLineFindings(endpointUrl, method, parameterName, output));
        return findings;
    }

    private static List<XssFinding> ParseJsonlFindings(
        string endpointUrl,
        string method,
        string parameterName,
        string output)
    {
        var findings = new List<XssFinding>();

        foreach (var rawLine in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.Length < 2 || line[0] != '{' || line[^1] != '}')
                continue;

            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;

                var findingType = GetString(root, "type") ?? "U";
                var injectType = GetString(root, "inject_type") ?? "unknown";
                var findingMethod = GetString(root, "method") ?? method;
                var pocUrl = GetString(root, "data") ?? endpointUrl;
                var findingParam = GetString(root, "param") ?? parameterName;
                var payload = GetString(root, "payload") ?? string.Empty;
                var evidence = GetString(root, "evidence") ?? string.Empty;
                var severity = GetString(root, "severity") ?? "unknown";
                var cwe = GetString(root, "cwe") ?? string.Empty;
                var notes = GetString(root, "message_str") ?? "dalfox JSONL finding.";

                if (string.IsNullOrWhiteSpace(payload) && string.IsNullOrWhiteSpace(evidence))
                    continue;

                findings.Add(new XssFinding(
                    EndpointUrl: endpointUrl,
                    HttpMethod: findingMethod,
                    ParameterName: findingParam,
                    PocUrl: pocUrl,
                    Payload: payload,
                    FindingType: findingType,
                    InjectType: injectType,
                    Severity: severity,
                    Cwe: cwe,
                    Evidence: evidence,
                    Notes: notes));
            }
            catch
            {
                // Ignore non-JSONL lines.
            }
        }

        return findings;
    }

    private static IEnumerable<XssFinding> ParsePocLineFindings(
        string endpointUrl,
        string method,
        string parameterName,
        string output)
    {
        var lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToList();

        var triggeredPayloadByType = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        {
            var triggered = TriggeredPayloadRegex.Match(line);
            if (!triggered.Success)
                continue;

            var key = triggered.Groups["type"].Value.Trim();
            var payload = triggered.Groups["payload"].Value.Trim();
            if (key.Length == 0 || payload.Length == 0)
                continue;
            triggeredPayloadByType[key] = payload;
        }

        foreach (var line in lines)
        {
            var poc = PocLineRegex.Match(line);
            if (!poc.Success)
                continue;

            var findingType = poc.Groups["type"].Value.Trim();
            var findingMethod = poc.Groups["method"].Value.Trim();
            var pocUrl = poc.Groups["url"].Value.Trim();
            var payload = triggeredPayloadByType.TryGetValue(findingType, out var candidatePayload)
                ? candidatePayload
                : string.Empty;

            yield return new XssFinding(
                EndpointUrl: endpointUrl,
                HttpMethod: string.IsNullOrWhiteSpace(findingMethod) ? method : findingMethod,
                ParameterName: parameterName,
                PocUrl: pocUrl,
                Payload: payload,
                FindingType: string.IsNullOrWhiteSpace(findingType) ? "U" : findingType,
                InjectType: "unknown",
                Severity: "unknown",
                Cwe: "CWE-79",
                Evidence: line,
                Notes: "dalfox PoC finding.");
        }
    }

    private static string? GetString(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out var value))
            return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : value.ToString();
    }

    private static string QuoteArg(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return "\"\"";
        return $"\"{input.Replace("\\", "\\\\").Replace("\"", "\\\"")}\"";
    }

    private static int GetBoundedInt(ToolRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var value))
            return fallback;
        return Math.Clamp(value, min, max);
    }

    private static string FirstLineOrEmpty(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return string.Empty;

        var line = value
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault()?
            .Trim();

        if (string.IsNullOrWhiteSpace(line))
            return string.Empty;
        return line.Length <= 220 ? line : line[..220];
    }

    protected override string GetCommandSummary(ToolRunRequest request)
    {
        var url = request.Inputs.TryGetValue("url", out var rawUrl) ? rawUrl : string.Empty;
        var method = request.Inputs.TryGetValue("httpMethod", out var rawMethod) && !string.IsNullOrWhiteSpace(rawMethod)
            ? rawMethod.Trim().ToUpperInvariant()
            : "GET";
        var parameter = request.Inputs.TryGetValue("parameterName", out var rawParam) ? rawParam : string.Empty;

        if (url.Length > 200)
            url = url[..200] + "...";

        return $"tool={Metadata.ToolId}; method={method}; param={parameter}; url={url}";
    }

    private ToolRunResult BuildTypedFailure(
        string errorType,
        string message,
        string rawOutput,
        CorrelationIds ids,
        DateTimeOffset startedAt,
        string? likelyCause = null) =>
        new(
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

    private async Task<string> ResolveWslDalfoxPathAsync(CancellationToken cancellationToken)
    {
        if (_wslResolveAttempted)
            return _cachedWslDalfoxPath ?? "dalfox";

        await WslResolveLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_wslResolveAttempted)
                return _cachedWslDalfoxPath ?? "dalfox";

            var found = await TryGetWslCommandPathAsync("dalfox", cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(found))
            {
                _cachedWslDalfoxPath = found;
                _wslResolveAttempted = true;
                return _cachedWslDalfoxPath;
            }

            Logger.Info("DalfoxXssTool: dalfox not found in WSL. Attempting install (apt -> go).", CorrelationIds.NewRequest());

            await RunWslProcessAsync("apt-get update", TimeSpan.FromMinutes(4), cancellationToken).ConfigureAwait(false);
            await RunWslProcessAsync("apt-get install -y dalfox", TimeSpan.FromMinutes(8), cancellationToken).ConfigureAwait(false);

            found = await TryGetWslCommandPathAsync("dalfox", cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(found))
            {
                _cachedWslDalfoxPath = found;
                _wslResolveAttempted = true;
                return _cachedWslDalfoxPath;
            }

            await RunWslProcessAsync("apt-get install -y golang-go", TimeSpan.FromMinutes(10), cancellationToken).ConfigureAwait(false);
            await RunWslProcessAsync("go install github.com/hahwul/dalfox/v2@latest", TimeSpan.FromMinutes(10), cancellationToken).ConfigureAwait(false);

            var homeInstall = await RunWslProcessAsync("test -x /root/go/bin/dalfox", TimeSpan.FromSeconds(20), cancellationToken)
                .ConfigureAwait(false);
            if (homeInstall.Success)
            {
                _cachedWslDalfoxPath = "/root/go/bin/dalfox";
            }
            else
            {
                found = await TryGetWslCommandPathAsync("dalfox", cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(found))
                    _cachedWslDalfoxPath = found;
            }
        }
        catch (Exception ex)
        {
            Logger.Warning($"DalfoxXssTool: WSL auto-install probe failed: {ex.Message}", CorrelationIds.NewRequest());
        }
        finally
        {
            _wslResolveAttempted = true;
            WslResolveLock.Release();
        }

        return _cachedWslDalfoxPath ?? "dalfox";
    }

    private async Task<string?> TryGetWslCommandPathAsync(string command, CancellationToken cancellationToken)
    {
        var result = await RunWslProcessAsync($"which {command}", TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
        if (!result.Success)
            return null;

        var line = result.StdOut
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault()?
            .Trim();

        return string.IsNullOrWhiteSpace(line) ? null : line;
    }

    private Task<ProcessRunResult> RunWslProcessAsync(
        string commandAndArgs,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var wslArgs = $"-d kali-linux -u root -- {commandAndArgs}";
        return ProcessRunner.RunAsync(
            new ProcessRunOptions("wsl.exe", wslArgs, Directory.GetCurrentDirectory(), timeout),
            cancellationToken);
    }

    private sealed record XssFinding(
        string EndpointUrl,
        string HttpMethod,
        string ParameterName,
        string PocUrl,
        string Payload,
        string FindingType,
        string InjectType,
        string Severity,
        string Cwe,
        string Evidence,
        string Notes);
}
