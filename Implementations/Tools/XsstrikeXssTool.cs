using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;
using RTFMv2.Core.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Runs XSStrike against a single discovered parameter target.
/// Intended as fallback when dalfox fails.
/// </summary>
public sealed class XsstrikeXssTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 180;
    private const string InjectionPlaceholder = "INJECT_HERE";
    private static readonly SemaphoreSlim WslResolveLock = new(1, 1);
    private static bool _wslResolveAttempted;
    private static string? _cachedWslXsstrikePath;

    private static readonly Regex PayloadRegex = new(
        @"payload\s*:\s*(?<payload>.+)$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex UrlRegex = new(
        @"https?://[^\s'\""]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex AnsiRegex = new(
        @"\x1b\[[0-9;]*[a-zA-Z]",
        RegexOptions.Compiled);

    public XsstrikeXssTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "xsstrike-xss-tool",
        Name: "XSStrike XSS Tool",
        Category: "xss-testing",
        Description: "Tests a single parameter target with XSStrike for potential XSS.",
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
            ["xsstrikePath"] = new("string", "XSStrike executable/script path (default: xsstrike).", false, "xsstrike"),
            ["timeoutSeconds"] = new("int", "Timeout per invocation in seconds (default: 180).", false, "180")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of XSS findings for this parameter.",
            ["findingCount"] = "Number of XSS findings detected.",
            ["attemptCount"] = "Number of XSStrike command attempts.",
            ["targetParameter"] = "Parameter tested.",
            ["targetUrl"] = "URL tested."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "xsstrike parameter xss test",
                "xsstrike -u <url>",
                "xsstrike -u {url}",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        TryGetInput(request, "parameterName", out var parameterName);
        var description = $"[DRY-RUN] Would run XSStrike against '{url}' parameter '{parameterName}'.";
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
        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 20, 1800);

        var runViaWsl = OperatingSystem.IsWindows();
        var xsstrikePath = request.Inputs.TryGetValue("xsstrikePath", out var xsstrikePathRaw) &&
                           !string.IsNullOrWhiteSpace(xsstrikePathRaw)
            ? xsstrikePathRaw.Trim()
            : "xsstrike";

        if (runViaWsl && !request.Inputs.ContainsKey("xsstrikePath"))
        {
            xsstrikePath = await ResolveWslXsstrikePathAsync(cancellationToken).ConfigureAwait(false);
        }
        else if (!runViaWsl && !request.Inputs.ContainsKey("xsstrikePath"))
        {
            try
            {
                xsstrikePath = await XsstrikeInstaller.EnsureInstalledAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Logger.Warning($"XsstrikeXssTool: installer check failed ({ex.Message}); falling back to '{xsstrikePath}'.", ids);
            }
        }

        var targetUrl = NormalizeTargetUrl(urlTemplate);
        var requestBody = NormalizeBodyTemplate(bodyTemplate);
        var args = BuildArguments(targetUrl, method, requestBody, cookieHeader, authHeader);
        var (executable, executableArgs, commandLine) = BuildExecution(runViaWsl, xsstrikePath, args);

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
            $"xsstrike attempt 1: {commandLine}",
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
            ? $"XSStrike detected {findings.Count} XSS finding(s) for parameter '{parameterName}'."
            : processResult.Success
                ? $"XSStrike tested parameter '{parameterName}' with no XSS findings."
                : $"XSStrike failed for parameter '{parameterName}'.";

        if (processResult.TimedOut)
        {
            return new ToolRunResult(
                Metadata.ToolId,
                ToolRunStatus.Timeout,
                evidence,
                processResult.CombinedOutput,
                parsedData,
                new ToolRunError("TimedOut", "XSStrike timed out.", null),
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
            new ToolRunError("NonZeroExit", "XSStrike exited with a non-zero status.", FirstLineOrEmpty(processResult.StdErr)),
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
        string method,
        string bodyTemplate,
        string cookieHeader,
        string authHeader)
    {
        var args = new List<string>
        {
            "-u",
            QuoteArg(targetUrl)
        };

        if (!string.IsNullOrWhiteSpace(bodyTemplate) &&
            method is "POST" or "PUT" or "PATCH" or "DELETE")
        {
            args.Add("--data");
            args.Add(QuoteArg(bodyTemplate));
        }

        var headerLines = new List<string>();
        if (!string.IsNullOrWhiteSpace(cookieHeader))
            headerLines.Add($"Cookie: {cookieHeader}");
        if (!string.IsNullOrWhiteSpace(authHeader))
            headerLines.Add($"Authorization: {NormalizeAuthorizationHeader(authHeader)}");

        if (headerLines.Count > 0)
        {
            args.Add("--headers");
            args.Add(QuoteArg(string.Join("\\n", headerLines)));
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
        string xsstrikePath,
        string toolArgs)
    {
        var isScript = xsstrikePath.EndsWith(".py", StringComparison.OrdinalIgnoreCase) ||
                       xsstrikePath.Contains("xsstrike.py", StringComparison.OrdinalIgnoreCase);

        if (runViaWsl)
        {
            var inner = isScript
                ? $"python3 {QuoteArg(xsstrikePath)} {toolArgs}"
                : $"{QuoteArg(xsstrikePath)} {toolArgs}";
            var args = $"-d kali-linux -u root -- {inner}";
            return ("wsl.exe", args, $"wsl.exe {args}");
        }

        if (isScript)
            return ("python3", $"{QuoteArg(xsstrikePath)} {toolArgs}", $"python3 {QuoteArg(xsstrikePath)} {toolArgs}");

        return (xsstrikePath, toolArgs, $"{xsstrikePath} {toolArgs}");
    }

    private static List<XssFinding> ParseFindings(
        string endpointUrl,
        string method,
        string parameterName,
        string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var cleaned = AnsiRegex.Replace(output, string.Empty);
        var findings = new List<XssFinding>();
        var lines = cleaned.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToList();

        var payloads = lines
            .Select(line => PayloadRegex.Match(line))
            .Where(m => m.Success)
            .Select(m => m.Groups["payload"].Value.Trim())
            .Where(v => v.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .Take(20)
            .ToList();

        var positiveLines = lines
            .Where(IsPositiveSignalLine)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(20)
            .ToList();

        if (payloads.Count == 0 && positiveLines.Count == 0)
            return findings;

        if (payloads.Count == 0)
            payloads.Add("(payload not explicitly reported)");

        if (positiveLines.Count == 0)
            positiveLines.Add("XSStrike reported payload activity.");

        foreach (var signal in positiveLines)
        {
            var pocUrl = TryExtractUrl(signal) ?? endpointUrl;
            foreach (var payload in payloads)
            {
                findings.Add(new XssFinding(
                    EndpointUrl: endpointUrl,
                    HttpMethod: method,
                    ParameterName: parameterName,
                    PocUrl: pocUrl,
                    Payload: payload,
                    FindingType: "xsstrike-heuristic",
                    InjectType: "unknown",
                    Severity: "medium",
                    Cwe: "CWE-79",
                    Evidence: signal,
                    Notes: "XSStrike reported potential XSS signal."));
            }
        }

        return findings;
    }

    private static bool IsPositiveSignalLine(string line)
    {
        if (line.Contains("not vulnerable", StringComparison.OrdinalIgnoreCase))
            return false;

        return line.Contains("vulnerable", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("possible xss", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("xss found", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("triggered", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("payload:", StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryExtractUrl(string line)
    {
        var match = UrlRegex.Match(line);
        return match.Success ? match.Value : null;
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

    private async Task<string> ResolveWslXsstrikePathAsync(CancellationToken cancellationToken)
    {
        if (_wslResolveAttempted)
            return _cachedWslXsstrikePath ?? "xsstrike";

        await WslResolveLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_wslResolveAttempted)
                return _cachedWslXsstrikePath ?? "xsstrike";

            var found = await TryGetWslCommandPathAsync("xsstrike", cancellationToken).ConfigureAwait(false)
                        ?? await TryGetWslCommandPathAsync("xsstrike.py", cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(found))
            {
                _cachedWslXsstrikePath = found;
                _wslResolveAttempted = true;
                return _cachedWslXsstrikePath;
            }

            Logger.Info("XsstrikeXssTool: xsstrike not found in WSL. Attempting install (apt -> pip).", CorrelationIds.NewRequest());

            await RunWslProcessAsync("apt-get update", TimeSpan.FromMinutes(4), cancellationToken).ConfigureAwait(false);
            await RunWslProcessAsync("apt-get install -y xsstrike", TimeSpan.FromMinutes(8), cancellationToken).ConfigureAwait(false);

            found = await TryGetWslCommandPathAsync("xsstrike", cancellationToken).ConfigureAwait(false)
                    ?? await TryGetWslCommandPathAsync("xsstrike.py", cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(found))
            {
                _cachedWslXsstrikePath = found;
                _wslResolveAttempted = true;
                return _cachedWslXsstrikePath;
            }

            await RunWslProcessAsync("pip3 install --break-system-packages xsstrike", TimeSpan.FromMinutes(10), cancellationToken)
                .ConfigureAwait(false);

            found = await TryGetWslCommandPathAsync("xsstrike", cancellationToken).ConfigureAwait(false)
                    ?? await TryGetWslCommandPathAsync("xsstrike.py", cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(found))
            {
                _cachedWslXsstrikePath = found;
                _wslResolveAttempted = true;
                return _cachedWslXsstrikePath;
            }

            var optScript = await RunWslProcessAsync("test -f /opt/XSStrike/xsstrike.py", TimeSpan.FromSeconds(20), cancellationToken)
                .ConfigureAwait(false);
            if (optScript.Success)
            {
                _cachedWslXsstrikePath = "/opt/XSStrike/xsstrike.py";
                _wslResolveAttempted = true;
                return _cachedWslXsstrikePath;
            }

            var altOptScript = await RunWslProcessAsync("test -f /opt/xsstrike/xsstrike.py", TimeSpan.FromSeconds(20), cancellationToken)
                .ConfigureAwait(false);
            if (altOptScript.Success)
                _cachedWslXsstrikePath = "/opt/xsstrike/xsstrike.py";
        }
        catch (Exception ex)
        {
            Logger.Warning($"XsstrikeXssTool: WSL auto-install probe failed: {ex.Message}", CorrelationIds.NewRequest());
        }
        finally
        {
            _wslResolveAttempted = true;
            WslResolveLock.Release();
        }

        return _cachedWslXsstrikePath ?? "xsstrike";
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
