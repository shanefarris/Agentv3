using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Runs ffuf against a single discovered parameter target.
/// Intended as fallback when wfuzz fails.
/// </summary>
public sealed class FfufParameterFuzzTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 120;
    private const string InputPlaceholder = "INJECT_HERE";
    private const string FuzzPlaceholder = "FUZZ";
    private const string DefaultWordlistPath = "/usr/share/wordlists/dirb/common.txt";

    private static readonly Regex FfufResultRegex = new(
        @"^(?<payload>\S+)\s+\[Status:\s*(?<status>\d+),\s*Size:\s*(?<size>\d+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public FfufParameterFuzzTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "ffuf-parameter-fuzz-tool",
        Name: "Ffuf Parameter Fuzz Tool",
        Category: "fuzzing",
        Description: "Fuzzes a single parameter target with ffuf.",
        SupportedPlatforms: ["Windows (WSL)", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"] = new("string", "URL template with INJECT_HERE placeholder.", true),
            ["parameterName"] = new("string", "Parameter name to fuzz.", true),
            ["httpMethod"] = new("string", "HTTP method (GET, POST, PUT, PATCH, DELETE).", false, "GET"),
            ["bodyTemplate"] = new("string", "Optional body template with INJECT_HERE placeholder.", false),
            ["cookies"] = new("string", "Cookie header value.", false),
            ["authHeader"] = new("string", "Optional Authorization header value.", false),
            ["wordlist"] = new("string", "Wordlist path (WSL/Linux).", false, DefaultWordlistPath),
            ["ffufPath"] = new("string", "ffuf binary path. Defaults to 'ffuf'.", false, "ffuf"),
            ["timeoutSeconds"] = new("int", "Timeout per invocation in seconds (default: 120).", false, "120")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of parameter fuzzing findings for this target.",
            ["findingCount"] = "Number of findings detected.",
            ["attemptCount"] = "Number of ffuf attempts.",
            ["targetParameter"] = "Parameter fuzzed.",
            ["targetUrl"] = "URL template fuzzed."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "ffuf parameter fuzzing",
                "ffuf -w <wordlist> -u <url> -fc 404 -mc all -s",
                "ffuf -w {wordlist} -u {url} -fc 404 -mc all -s",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        TryGetInput(request, "parameterName", out var parameterName);
        var description = $"[DRY-RUN] Would run ffuf against '{url}' parameter '{parameterName}'.";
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
        var wordlist = request.Inputs.TryGetValue("wordlist", out var wordlistRaw) && !string.IsNullOrWhiteSpace(wordlistRaw)
            ? wordlistRaw.Trim()
            : DefaultWordlistPath;
        var ffufPath = request.Inputs.TryGetValue("ffufPath", out var ffufPathRaw) && !string.IsNullOrWhiteSpace(ffufPathRaw)
            ? ffufPathRaw.Trim()
            : "ffuf";
        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 10, 1800);

        var fuzzUrl = BuildFuzzUrlTemplate(urlTemplate, parameterName);
        var fuzzBody = BuildFuzzBodyTemplate(bodyTemplate, parameterName);

        var runViaWsl = OperatingSystem.IsWindows();
        var args = BuildArguments(fuzzUrl, method, fuzzBody, cookieHeader, authHeader, wordlist);
        var (executable, executableArgs, commandLine) = BuildExecution(runViaWsl, ffufPath, args);

        var result = await ProcessRunner.RunAsync(
            new ProcessRunOptions(executable, executableArgs, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
            cancellationToken).ConfigureAwait(false);

        var findings = ParseFindings(urlTemplate, method, parameterName, result.CombinedOutput)
            .GroupBy(f => $"{f.EndpointUrl}|{f.HttpMethod}|{f.ParameterName}|{f.Payload}|{f.HttpStatusCode}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        var commandArtifact = EvidenceArtifact.FromInlineData(
            ArtifactType.Command,
            $"ffuf attempt 1: {commandLine}",
            $"CMD: {commandLine}\nEXIT: {result.ExitCode} | TIMEDOUT: {result.TimedOut}\n--- STDOUT ---\n{result.StdOut}\n--- STDERR ---\n{result.StdErr}");

        var findingsJson = JsonSerializer.Serialize(findings);
        var evidence = new List<EvidenceArtifact>
        {
            commandArtifact,
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"Parameter fuzz findings: {parameterName}", findingsJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["findingsJson"] = findingsJson,
            ["findingCount"] = findings.Count.ToString(),
            ["attemptCount"] = "1",
            ["targetParameter"] = parameterName,
            ["targetUrl"] = urlTemplate
        };

        var summary = findings.Count > 0
            ? $"ffuf detected {findings.Count} parameter fuzz finding(s) for '{parameterName}'."
            : result.Success
                ? $"ffuf tested parameter '{parameterName}' with no high-signal findings."
                : $"ffuf failed for parameter '{parameterName}'.";

        if (result.TimedOut)
        {
            return new ToolRunResult(
                Metadata.ToolId,
                ToolRunStatus.Timeout,
                evidence,
                result.CombinedOutput,
                parsedData,
                new ToolRunError("TimedOut", "ffuf timed out.", null),
                [],
                [],
                [],
                startedAt,
                DateTimeOffset.UtcNow,
                ids);
        }

        if (result.Success || findings.Count > 0)
            return BuildSuccess(evidence, summary, parsedData, [], [], ids, startedAt);

        return new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Failed,
            evidence,
            result.CombinedOutput,
            parsedData,
            new ToolRunError("NonZeroExit", "ffuf exited with a non-zero status.", FirstLineOrEmpty(result.StdErr)),
            [],
            [],
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            ids);
    }

    private static string BuildArguments(
        string urlTemplate,
        string method,
        string bodyTemplate,
        string cookieHeader,
        string authHeader,
        string wordlist)
    {
        var args = new List<string>
        {
            "-w",
            QuoteArg(wordlist),
            "-u",
            QuoteArg(urlTemplate),
            "-fc",
            "404",
            "-mc",
            "all",
            "-s"
        };

        if (!string.IsNullOrWhiteSpace(bodyTemplate) &&
            method is "POST" or "PUT" or "PATCH" or "DELETE")
        {
            args.Add("-X");
            args.Add(method);
            args.Add("-d");
            args.Add(QuoteArg(bodyTemplate));
            args.Add("-H");
            args.Add(QuoteArg("Content-Type: application/x-www-form-urlencoded"));
        }

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            args.Add("-H");
            args.Add(QuoteArg($"Cookie: {cookieHeader}"));
        }
        if (!string.IsNullOrWhiteSpace(authHeader))
        {
            args.Add("-H");
            args.Add(QuoteArg($"Authorization: {NormalizeAuthorizationHeader(authHeader)}"));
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
        string ffufPath,
        string toolArgs)
    {
        if (runViaWsl)
        {
            var args = $"-d kali-linux -u root -- {QuoteArg(ffufPath)} {toolArgs}";
            return ("wsl.exe", args, $"wsl.exe {args}");
        }

        return (ffufPath, toolArgs, $"{ffufPath} {toolArgs}");
    }

    private static List<ParameterFuzzFinding> ParseFindings(
        string endpointUrl,
        string method,
        string parameterName,
        string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var findings = new List<ParameterFuzzFinding>();
        foreach (var rawLine in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
                continue;

            var match = FfufResultRegex.Match(line);
            if (!match.Success)
                continue;

            if (!int.TryParse(match.Groups["status"].Value, out var statusCode))
                continue;
            _ = int.TryParse(match.Groups["size"].Value, out var responseSize);
            var payload = match.Groups["payload"].Value.Trim();

            var verdict = EvaluateStatus(statusCode);
            if (!verdict.IsPotentialFinding)
                continue;

            findings.Add(new ParameterFuzzFinding(
                endpointUrl,
                method,
                parameterName,
                payload,
                statusCode,
                responseSize,
                verdict.Indicator,
                verdict.Notes));
        }

        return findings;
    }

    private static (bool IsPotentialFinding, string Indicator, string Notes) EvaluateStatus(int statusCode)
    {
        if (statusCode >= 500)
            return (true, "server-error", "Server error response observed for fuzz payload.");
        if (statusCode is 200 or 201 or 202 or 204)
            return (true, "success-response", "Request accepted with success status for fuzz payload.");
        if (statusCode is 301 or 302 or 307 or 308)
            return (true, "redirect-response", "Redirect response observed for fuzz payload.");
        if (statusCode is 401 or 403)
            return (true, "authz-response", "Authorization response observed for fuzz payload.");
        if (statusCode == 429)
            return (true, "rate-limit", "Rate limiting response observed while fuzzing.");
        return (false, "ignored-status", "Status code ignored for finding output.");
    }

    private static string BuildFuzzUrlTemplate(string urlTemplate, string parameterName)
    {
        var replaced = urlTemplate.Replace(InputPlaceholder, FuzzPlaceholder, StringComparison.Ordinal);
        if (replaced.Contains(FuzzPlaceholder, StringComparison.Ordinal))
            return replaced;

        if (!Uri.TryCreate(replaced, UriKind.Absolute, out var uri))
            return replaced;

        var query = string.IsNullOrWhiteSpace(uri.Query) ? string.Empty : uri.Query.TrimStart('?');
        var pairs = query.Length == 0
            ? new List<string>()
            : query.Split('&', StringSplitOptions.RemoveEmptyEntries).ToList();
        pairs.Add($"{Uri.EscapeDataString(parameterName)}={FuzzPlaceholder}");

        var builder = new UriBuilder(uri) { Query = string.Join("&", pairs) };
        return builder.Uri.AbsoluteUri;
    }

    private static string BuildFuzzBodyTemplate(string bodyTemplate, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(bodyTemplate))
            return string.Empty;

        var replaced = bodyTemplate.Replace(InputPlaceholder, FuzzPlaceholder, StringComparison.Ordinal);
        if (replaced.Contains(FuzzPlaceholder, StringComparison.Ordinal))
            return replaced;

        if (replaced.Contains('='))
            return replaced + $"&{Uri.EscapeDataString(parameterName)}={FuzzPlaceholder}";

        return $"{Uri.EscapeDataString(parameterName)}={FuzzPlaceholder}";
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

    private sealed record ParameterFuzzFinding(
        string EndpointUrl,
        string HttpMethod,
        string ParameterName,
        string Payload,
        int HttpStatusCode,
        int ResponseSize,
        string Indicator,
        string Notes);
}
