using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Sends a multipart/form-data upload probe for one discovered upload parameter.
/// Uses curl and supports a header-enhanced retry using captured request headers.
/// </summary>
public sealed class CurlFileUploadTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 120;
    private const string DefaultContentType = "text/plain";
    private const string DefaultFilename = "rtfm-upload-test.txt";
    private const string DefaultPayload = "RTFM_UPLOAD_TEST";

    private static readonly Regex HttpStatusRegex = new(
        @"HTTP/\d(?:\.\d)?\s+(?<status>\d{3})",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex HttpUrlRegex = new(
        @"https?://[^\s""'>]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex RelativeUploadRegex = new(
        @"(?:/|\\)(?:uploads?|files?|media)(?:/|\\)[^\s""'<>]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public CurlFileUploadTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "curl-file-upload-tool",
        Name: "Curl File Upload Tool",
        Category: "file-upload-testing",
        Description: "Probes file upload endpoints with curl multipart requests and parses potential upload signals.",
        SupportedPlatforms: ["Windows (WSL)", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"] = new("string", "Upload endpoint URL.", true),
            ["fileParameterName"] = new("string", "Multipart form parameter used for file uploads.", true),
            ["httpMethod"] = new("string", "HTTP method (defaults to POST).", false, "POST"),
            ["bodyTemplate"] = new("string", "Optional urlencoded support fields (key=value&key2=value2).", false),
            ["cookies"] = new("string", "Cookie header value.", false),
            ["authHeader"] = new("string", "Optional Authorization header value.", false),
            ["headersText"] = new("string", "Captured request headers text for fallback retry.", false),
            ["curlPath"] = new("string", "curl executable path (default: curl).", false, "curl"),
            ["timeoutSeconds"] = new("int", "Timeout per invocation in seconds (default: 120).", false, "120"),
            ["uploadTestFilename"] = new("string", "Filename used for upload probe.", false, DefaultFilename),
            ["uploadTestPayload"] = new("string", "Content written into the probe file.", false, DefaultPayload),
            ["uploadContentType"] = new("string", "Content-Type used for uploaded probe file.", false, DefaultContentType),
            ["probeLabel"] = new("string", "Optional label for this probe run (e.g., baseline-allowed, blocked-policy-probe).", false)
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of file upload findings for this target.",
            ["findingCount"] = "Number of findings detected.",
            ["attemptCount"] = "Number of curl command attempts.",
            ["headerFallbackUsed"] = "true if captured-header retry was attempted.",
            ["targetParameter"] = "Upload parameter tested.",
            ["targetUrl"] = "Endpoint tested.",
            ["uploadedFileName"] = "Uploaded filename used in this probe.",
            ["probeLabel"] = "Probe label supplied by task.",
            ["uploadAccepted"] = "true when response indicates upload acceptance.",
            ["uploadRejected"] = "true when response indicates explicit rejection.",
            ["runOutcome"] = "Accepted|Rejected|Unknown|ExecutionFailed."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "curl multipart upload probe",
                "curl -X POST -F <fileParam>=@<file>",
                "curl -X {httpMethod} -F {fileParameterName}=@{tempFile}",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        TryGetInput(request, "fileParameterName", out var fileParameterName);
        var description = $"[DRY-RUN] Would run curl file upload probe against '{url}' file parameter '{fileParameterName}'.";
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

        if (!TryGetInput(request, "url", out var url))
            return BuildTypedFailure("MissingUrl", "Required input 'url' is missing.", string.Empty, ids, startedAt);
        if (!TryGetInput(request, "fileParameterName", out var fileParameterName))
            return BuildTypedFailure("MissingFileParameter", "Required input 'fileParameterName' is missing.", string.Empty, ids, startedAt);

        var method = request.Inputs.TryGetValue("httpMethod", out var rawMethod) && !string.IsNullOrWhiteSpace(rawMethod)
            ? rawMethod.Trim().ToUpperInvariant()
            : "POST";
        if (method == "GET")
            method = "POST";

        var bodyTemplate = request.Inputs.TryGetValue("bodyTemplate", out var rawBodyTemplate)
            ? rawBodyTemplate
            : string.Empty;
        var cookieHeader = request.Inputs.TryGetValue("cookies", out var rawCookieHeader)
            ? rawCookieHeader
            : string.Empty;
        var authHeader = request.Inputs.TryGetValue("authHeader", out var rawAuthHeader)
            ? rawAuthHeader
            : string.Empty;
        var headersText = request.Inputs.TryGetValue("headersText", out var rawHeadersText)
            ? rawHeadersText
            : string.Empty;
        var curlPath = request.Inputs.TryGetValue("curlPath", out var rawCurlPath) && !string.IsNullOrWhiteSpace(rawCurlPath)
            ? rawCurlPath.Trim()
            : "curl";
        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 10, 1800);
        var uploadFilename = request.Inputs.TryGetValue("uploadTestFilename", out var rawFilename) && !string.IsNullOrWhiteSpace(rawFilename)
            ? rawFilename.Trim()
            : DefaultFilename;
        var uploadPayload = request.Inputs.TryGetValue("uploadTestPayload", out var rawPayload) && !string.IsNullOrWhiteSpace(rawPayload)
            ? rawPayload
            : DefaultPayload;
        var uploadContentType = request.Inputs.TryGetValue("uploadContentType", out var rawContentType) && !string.IsNullOrWhiteSpace(rawContentType)
            ? rawContentType.Trim()
            : DefaultContentType;
        var probeLabel = request.Inputs.TryGetValue("probeLabel", out var rawProbeLabel) && !string.IsNullOrWhiteSpace(rawProbeLabel)
            ? rawProbeLabel.Trim()
            : "default";

        var runViaWsl = OperatingSystem.IsWindows();
        var attempts = new List<UploadAttempt>();
        var findings = new List<FileUploadFinding>();
        var headerFallbackUsed = false;

        var tempPayloadPath = Path.Combine(Path.GetTempPath(), $"rtfm-upload-{Guid.NewGuid():N}.tmp");
        try
        {
            await File.WriteAllTextAsync(tempPayloadPath, uploadPayload, cancellationToken).ConfigureAwait(false);

            var uploadPathForTool = runViaWsl
                ? ToWslPath(tempPayloadPath)
                : tempPayloadPath;

            var supportFields = ParseUrlEncodedFields(bodyTemplate);

            var primaryArgs = BuildArguments(
                url,
                method,
                fileParameterName,
                uploadPathForTool,
                uploadFilename,
                uploadContentType,
                supportFields,
                cookieHeader,
                authHeader,
                additionalHeaders: []);

            var primaryAttempt = await ExecuteCurlAsync(runViaWsl, curlPath, primaryArgs, timeoutSeconds, cancellationToken)
                .ConfigureAwait(false);
            attempts.Add(primaryAttempt);
            findings.AddRange(ParseFindings(url, method, fileParameterName, uploadFilename, primaryAttempt.CombinedOutput));

            var additionalHeaders = ParseCapturedHeaders(headersText, cookieHeader);
            var shouldFallback = findings.Count == 0 && !primaryAttempt.Success && additionalHeaders.Count > 0;
            if (shouldFallback)
            {
                headerFallbackUsed = true;
                var fallbackArgs = BuildArguments(
                    url,
                    method,
                    fileParameterName,
                    uploadPathForTool,
                    uploadFilename,
                    uploadContentType,
                    supportFields,
                    cookieHeader,
                    authHeader,
                    additionalHeaders);

                var fallbackAttempt = await ExecuteCurlAsync(runViaWsl, curlPath, fallbackArgs, timeoutSeconds, cancellationToken)
                    .ConfigureAwait(false);
                attempts.Add(fallbackAttempt);
                findings.AddRange(ParseFindings(url, method, fileParameterName, uploadFilename, fallbackAttempt.CombinedOutput));
            }
        }
        finally
        {
            TryDeleteFile(tempPayloadPath);
        }

        var dedupedFindings = findings
            .GroupBy(f => $"{f.EndpointUrl}|{f.HttpMethod}|{f.FileParameterName}|{f.Indicator}|{f.HttpStatusCode}|{f.EvidenceUrl}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        var anySuccess = attempts.Any(a => a.Success);
        var anyTimedOut = attempts.Any(a => a.TimedOut);
        var allTimedOut = attempts.Count > 0 && attempts.All(a => a.TimedOut);

        var commandEvidence = attempts.Select((attempt, i) =>
                EvidenceArtifact.FromInlineData(
                    ArtifactType.Command,
                    $"curl upload attempt {i + 1}: {attempt.CommandLine}",
                    $"CMD: {attempt.CommandLine}\nEXIT: {attempt.ExitCode} | TIMEDOUT: {attempt.TimedOut}\n--- STDOUT ---\n{attempt.StdOut}\n--- STDERR ---\n{attempt.StdErr}"))
            .ToList();

        var findingsJson = JsonSerializer.Serialize(dedupedFindings);
        var evidence = new List<EvidenceArtifact>(commandEvidence)
        {
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"File upload findings: {fileParameterName}", findingsJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["findingsJson"] = findingsJson,
            ["findingCount"] = dedupedFindings.Count.ToString(),
            ["attemptCount"] = attempts.Count.ToString(),
            ["headerFallbackUsed"] = headerFallbackUsed.ToString().ToLowerInvariant(),
            ["targetParameter"] = fileParameterName,
            ["targetUrl"] = url,
            ["uploadedFileName"] = uploadFilename,
            ["probeLabel"] = probeLabel
        };

        var combinedOutput = string.Join("\n", attempts.Select(a => a.CombinedOutput));
        var normalizedCombinedOutput = combinedOutput.ToLowerInvariant();
        var uploadRejected = ContainsAny(normalizedCombinedOutput,
            "upload failed", "failed to upload", "invalid file", "not allowed", "forbidden", "permission denied",
            "file type not allowed", "extension not allowed", "disallowed", "denied");
        var uploadAccepted = dedupedFindings.Any(f =>
            f.Indicator.Equals("upload-accepted", StringComparison.OrdinalIgnoreCase) ||
            f.Indicator.Equals("possible-upload", StringComparison.OrdinalIgnoreCase));

        parsedData["uploadAccepted"] = uploadAccepted.ToString().ToLowerInvariant();
        parsedData["uploadRejected"] = uploadRejected.ToString().ToLowerInvariant();
        parsedData["runOutcome"] = !anySuccess
            ? "ExecutionFailed"
            : uploadAccepted
                ? "Accepted"
                : uploadRejected
                    ? "Rejected"
                    : "Unknown";

        var summary = dedupedFindings.Count > 0
            ? $"curl upload probe detected {dedupedFindings.Count} finding signal(s) for '{fileParameterName}'."
            : anySuccess
                ? $"curl upload probe tested '{fileParameterName}' with no high-signal findings."
                : $"curl upload probe failed for '{fileParameterName}'.";
        if (anyTimedOut)
            summary += " At least one attempt timed out.";

        Logger.Info($"CurlFileUploadTool: {summary}", ids);

        if (allTimedOut)
            return BuildFailure(ToolRunStatus.Timeout, "curl upload probe timed out for all attempts.", summary, ids, startedAt);

        if (dedupedFindings.Count > 0 || anySuccess)
            return BuildSuccess(evidence, summary, parsedData, [], [], ids, startedAt);

        return BuildTypedFailure(
            "NonZeroExit",
            "curl upload probe could not execute successfully for this target.",
            string.Join("\n\n", attempts.Select(a => a.CombinedOutput)),
            ids,
            startedAt);
    }

    private async Task<UploadAttempt> ExecuteCurlAsync(
        bool runViaWsl,
        string curlPath,
        string toolArgs,
        int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        if (runViaWsl)
        {
            var args = $"-d kali-linux -u root -- {QuoteArg(curlPath)} {toolArgs}";
            var result = await ProcessRunner.RunAsync(
                new ProcessRunOptions("wsl.exe", args, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
                cancellationToken).ConfigureAwait(false);
            return new UploadAttempt($"wsl.exe {args}", result.ExitCode, result.TimedOut, result.StdOut, result.StdErr);
        }

        var nativeResult = await ProcessRunner.RunAsync(
            new ProcessRunOptions(curlPath, toolArgs, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
            cancellationToken).ConfigureAwait(false);
        return new UploadAttempt($"{curlPath} {toolArgs}", nativeResult.ExitCode, nativeResult.TimedOut, nativeResult.StdOut, nativeResult.StdErr);
    }

    private static string BuildArguments(
        string url,
        string method,
        string fileParameterName,
        string uploadPath,
        string uploadFilename,
        string uploadContentType,
        IReadOnlyList<FormField> supportFields,
        string cookieHeader,
        string authHeader,
        IReadOnlyList<string> additionalHeaders)
    {
        var args = new List<string>
        {
            "-i",
            "-sS",
            "-k",
            "-X",
            method,
            QuoteArg(url),
            "-F",
            QuoteArg($"{fileParameterName}=@{uploadPath};filename={uploadFilename};type={uploadContentType}")
        };

        foreach (var field in supportFields)
        {
            args.Add("-F");
            args.Add(QuoteArg($"{field.Name}={field.Value}"));
        }

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            args.Add("-b");
            args.Add(QuoteArg(cookieHeader));
        }
        if (!string.IsNullOrWhiteSpace(authHeader))
        {
            args.Add("-H");
            args.Add(QuoteArg($"Authorization: {NormalizeAuthorizationHeader(authHeader)}"));
        }

        foreach (var header in additionalHeaders)
        {
            args.Add("-H");
            args.Add(QuoteArg(header));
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

    private static List<FormField> ParseUrlEncodedFields(string? bodyTemplate)
    {
        var fields = new List<FormField>();
        if (string.IsNullOrWhiteSpace(bodyTemplate))
            return fields;

        foreach (var segment in bodyTemplate.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = segment.Split('=', 2);
            var name = Uri.UnescapeDataString(pair[0]).Trim();
            if (string.IsNullOrWhiteSpace(name))
                continue;

            var value = pair.Length > 1 ? Uri.UnescapeDataString(pair[1]) : string.Empty;
            fields.Add(new FormField(name, value));
        }

        return fields;
    }

    private static List<string> ParseCapturedHeaders(string? headersText, string cookieHeader)
    {
        var additionalHeaders = new List<string>();
        if (string.IsNullOrWhiteSpace(headersText))
            return additionalHeaders;

        foreach (var rawLine in headersText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
                continue;
            if (line.StartsWith("GET ", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("POST ", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("PUT ", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("PATCH ", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("DELETE ", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var separator = line.IndexOf(':');
            if (separator <= 0)
                continue;

            var headerName = line[..separator].Trim();
            var headerValue = line[(separator + 1)..].Trim();
            if (headerName.Length == 0 || headerValue.Length == 0)
                continue;

            if (headerName.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                headerName.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                headerName.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) ||
                headerName.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                headerName.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            additionalHeaders.Add($"{headerName}: {headerValue}");
        }

        // If caller passed explicit cookie header, prefer -b; otherwise preserve captured Cookie header as -H.
        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            additionalHeaders = additionalHeaders
                .Where(h => !h.StartsWith("Cookie:", StringComparison.OrdinalIgnoreCase))
                .ToList();
        }

        return additionalHeaders;
    }

    private static List<FileUploadFinding> ParseFindings(
        string endpointUrl,
        string method,
        string fileParameterName,
        string uploadFilename,
        string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var findings = new List<FileUploadFinding>();
        var statusCode = ExtractFinalStatusCode(output);
        var normalizedOutput = output.ToLowerInvariant();
        var successSignal = ContainsAny(normalizedOutput,
            "upload successful", "uploaded successfully", "file uploaded", "file saved", "saved to", "stored at");
        var failureSignal = ContainsAny(normalizedOutput,
            "upload failed", "failed to upload", "invalid file", "not allowed", "forbidden", "permission denied");
        var filenameEchoed = normalizedOutput.Contains(uploadFilename.ToLowerInvariant(), StringComparison.Ordinal);
        var evidenceUrl = TryExtractEvidenceUrl(output, uploadFilename);
        var responseSnippet = BuildSnippet(output, 240);

        if (statusCode >= 500)
        {
            findings.Add(new FileUploadFinding(
                EndpointUrl: endpointUrl,
                HttpMethod: method,
                FileParameterName: fileParameterName,
                HttpStatusCode: statusCode,
                Indicator: "server-error",
                UploadedFileName: uploadFilename,
                EvidenceUrl: evidenceUrl,
                Notes: "Server-side error observed while handling upload payload.",
                ResponseSnippet: responseSnippet));
        }
        else if (successSignal || filenameEchoed)
        {
            findings.Add(new FileUploadFinding(
                EndpointUrl: endpointUrl,
                HttpMethod: method,
                FileParameterName: fileParameterName,
                HttpStatusCode: statusCode,
                Indicator: "upload-accepted",
                UploadedFileName: uploadFilename,
                EvidenceUrl: evidenceUrl,
                Notes: "Response suggests upload content may have been accepted or reflected.",
                ResponseSnippet: responseSnippet));
        }
        else if (!failureSignal && statusCode is >= 200 and < 400)
        {
            findings.Add(new FileUploadFinding(
                EndpointUrl: endpointUrl,
                HttpMethod: method,
                FileParameterName: fileParameterName,
                HttpStatusCode: statusCode,
                Indicator: "possible-upload",
                UploadedFileName: uploadFilename,
                EvidenceUrl: evidenceUrl,
                Notes: "Upload request returned success/redirect status without explicit rejection markers.",
                ResponseSnippet: responseSnippet));
        }

        return findings;
    }

    private static int ExtractFinalStatusCode(string output)
    {
        var status = 0;
        foreach (Match match in HttpStatusRegex.Matches(output))
        {
            if (int.TryParse(match.Groups["status"].Value, out var parsed))
                status = parsed;
        }

        return status;
    }

    private static string TryExtractEvidenceUrl(string output, string filename)
    {
        foreach (Match match in HttpUrlRegex.Matches(output))
        {
            var candidate = match.Value.Trim();
            if (candidate.Contains(filename, StringComparison.OrdinalIgnoreCase) ||
                candidate.Contains("/upload", StringComparison.OrdinalIgnoreCase) ||
                candidate.Contains("/file", StringComparison.OrdinalIgnoreCase))
            {
                return candidate;
            }
        }

        var relative = RelativeUploadRegex.Match(output);
        if (relative.Success)
            return relative.Value;

        return string.Empty;
    }

    private static bool ContainsAny(string haystack, params string[] needles)
    {
        foreach (var needle in needles)
        {
            if (haystack.Contains(needle, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private static string BuildSnippet(string output, int maxChars)
    {
        if (string.IsNullOrWhiteSpace(output))
            return string.Empty;

        var normalized = output.Replace('\r', '\n').Trim();
        if (normalized.Length <= maxChars)
            return normalized;
        return normalized[..maxChars] + "...";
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

    private static string ToWslPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return path;

        var trimmed = path.Trim().Trim('"');
        var driveMatch = Regex.Match(trimmed, @"^(?<drive>[A-Za-z]):[\\/](?<rest>.*)$");
        if (!driveMatch.Success)
            return trimmed.Replace('\\', '/');

        var drive = char.ToLowerInvariant(driveMatch.Groups["drive"].Value[0]);
        var rest = driveMatch.Groups["rest"].Value.Replace('\\', '/');
        return $"/mnt/{drive}/{rest}";
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Ignore temp-file cleanup issues.
        }
    }

    protected override string GetCommandSummary(ToolRunRequest request)
    {
        var url = request.Inputs.TryGetValue("url", out var rawUrl) ? rawUrl : string.Empty;
        var method = request.Inputs.TryGetValue("httpMethod", out var rawMethod) && !string.IsNullOrWhiteSpace(rawMethod)
            ? rawMethod.Trim().ToUpperInvariant()
            : "POST";
        var parameter = request.Inputs.TryGetValue("fileParameterName", out var rawParam) ? rawParam : string.Empty;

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

    private sealed record UploadAttempt(
        string CommandLine,
        int ExitCode,
        bool TimedOut,
        string StdOut,
        string StdErr)
    {
        public bool Success => ExitCode == 0 && !TimedOut;
        public string CombinedOutput =>
            string.IsNullOrWhiteSpace(StdErr) ? StdOut : $"{StdOut}\n--- STDERR ---\n{StdErr}";
    }

    private sealed record FormField(string Name, string Value);

    private sealed record FileUploadFinding(
        string EndpointUrl,
        string HttpMethod,
        string FileParameterName,
        int HttpStatusCode,
        string Indicator,
        string UploadedFileName,
        string EvidenceUrl,
        string Notes,
        string ResponseSnippet);
}
