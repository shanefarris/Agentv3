using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Runs sqlmap against a single discovered parameter target.
/// Primary mode uses -u/-p; on failure or no signal, it falls back to -r with a synthesized request file.
/// </summary>
public sealed class SqlmapSqlInjectionTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 240;
    private const string InjectionPlaceholder = "INJECT_HERE";

    private static readonly Regex DbmsRegex = new(
        @"back-end DBMS:\s*(?<dbms>.+)$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Multiline);

    private static readonly Regex PayloadRegex = new(
        @"payload:\s*(?<payload>.+)$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Multiline);

    private static readonly Regex TypeRegex = new(
        @"type:\s*(?<type>.+)$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Multiline);

    public SqlmapSqlInjectionTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "sqlmap-sql-injection-tool",
        Name: "Sqlmap SQL Injection Tool",
        Category: "injection-testing",
        Description: "Tests a single parameter target with sqlmap. Falls back to sqlmap -r request mode when needed.",
        SupportedPlatforms: ["Windows (WSL)", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"] = new("string", "URL template to test (use INJECT_HERE placeholder where possible).", true),
            ["parameterName"] = new("string", "Parameter name to test.", true),
            ["httpMethod"] = new("string", "HTTP method (GET, POST, PUT, PATCH, DELETE).", false, "GET"),
            ["bodyTemplate"] = new("string", "Optional body template with INJECT_HERE for non-GET requests.", false),
            ["cookies"] = new("string", "Cookie header value.", false),
            ["authHeader"] = new("string", "Optional Authorization header value.", false),
            ["headersText"] = new("string", "Captured headers text used to build -r request fallback.", false),
            ["sqlmapPath"] = new("string", "sqlmap executable path (default: sqlmap).", false, "sqlmap"),
            ["timeoutSeconds"] = new("int", "Timeout per sqlmap invocation in seconds (default: 240).", false, "240"),
            ["dbms"] = new("string", "Optional DBMS hint (mysql, postgresql, mssql, oracle, sqlite).", false)
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["findingsJson"] = "JSON array of SQL injection findings for this parameter.",
            ["findingCount"] = "Number of SQLi findings detected.",
            ["requestFallbackUsed"] = "true if -r fallback was attempted.",
            ["attemptCount"] = "Number of sqlmap command attempts.",
            ["targetParameter"] = "Parameter tested.",
            ["authHeaderUsed"] = "true if an Authorization header was passed."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "sqlmap parameter test",
                "sqlmap -u <url> -p <parameter>",
                "sqlmap -u {url} -p {parameterName} --batch --smart --level=2 --risk=1",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        TryGetInput(request, "parameterName", out var parameterName);
        var description = $"[DRY-RUN] Would run sqlmap against '{url}' parameter '{parameterName}'.";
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
        var headersText = request.Inputs.TryGetValue("headersText", out var headersRaw) ? headersRaw : string.Empty;
        var sqlmapPath = request.Inputs.TryGetValue("sqlmapPath", out var sqlmapPathRaw) && !string.IsNullOrWhiteSpace(sqlmapPathRaw)
            ? sqlmapPathRaw.Trim()
            : "sqlmap";
        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 30, 1800);

        var dbmsArg = request.Inputs.TryGetValue("dbms", out var dbmsRaw)
            ? NormalizeDbmsToSqlmapArg(dbmsRaw)
            : null;

        var runViaWsl = OperatingSystem.IsWindows();
        var attempts = new List<SqlmapAttempt>();
        var findings = new List<SqlInjectionFinding>();
        var requestFallbackUsed = false;
        var requestFileBuildError = string.Empty;

        var primaryArgs = BuildPrimaryArguments(urlTemplate, parameterName, method, bodyTemplate, cookieHeader, authHeader, dbmsArg);
        var primaryAttempt = await ExecuteSqlmapAsync(runViaWsl, sqlmapPath, primaryArgs, timeoutSeconds, cancellationToken)
            .ConfigureAwait(false);
        attempts.Add(primaryAttempt);
        findings.AddRange(ParseFindings(urlTemplate, method, parameterName, primaryAttempt.CombinedOutput));

        var shouldFallback = findings.Count == 0 &&
                             (!primaryAttempt.Success || OutputSuggestsRequestFileFallback(primaryAttempt.CombinedOutput));

        string? requestFilePath = null;
        try
        {
            if (shouldFallback &&
                TryBuildRequestFile(
                    urlTemplate,
                    method,
                    bodyTemplate,
                    headersText,
                    cookieHeader,
                    out requestFilePath,
                    out requestFileBuildError))
            {
                requestFallbackUsed = true;
                var requestArgPath = runViaWsl ? ToWslPath(requestFilePath) : requestFilePath;
                var fallbackArgs = BuildRequestFileArguments(requestArgPath, parameterName, cookieHeader, authHeader, dbmsArg);
                var fallbackAttempt = await ExecuteSqlmapAsync(runViaWsl, sqlmapPath, fallbackArgs, timeoutSeconds, cancellationToken)
                    .ConfigureAwait(false);
                attempts.Add(fallbackAttempt);
                findings.AddRange(ParseFindings(urlTemplate, method, parameterName, fallbackAttempt.CombinedOutput));
            }
            else if (shouldFallback && !string.IsNullOrWhiteSpace(requestFileBuildError))
            {
                attempts.Add(SqlmapAttempt.BuildError($"sqlmap -r build-failure: {requestFileBuildError}"));
            }
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(requestFilePath))
                TryDeleteFile(requestFilePath);
        }

        var dedupedFindings = findings
            .GroupBy(f => $"{f.EndpointUrl}|{f.HttpMethod}|{f.ParameterName}|{f.Payload}|{f.Indicator}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        var anySuccess = attempts.Any(a => a.Success);
        var anyTimedOut = attempts.Any(a => a.TimedOut);
        var allTimedOut = attempts.Count > 0 && attempts.All(a => a.TimedOut);

        var commandEvidence = attempts.Select((attempt, i) =>
                EvidenceArtifact.FromInlineData(
                    ArtifactType.Command,
                    $"sqlmap attempt {i + 1}: {attempt.CommandLine}",
                    $"CMD: {attempt.CommandLine}\nEXIT: {attempt.ExitCode} | TIMEDOUT: {attempt.TimedOut}\n--- STDOUT ---\n{attempt.StdOut}\n--- STDERR ---\n{attempt.StdErr}"))
            .ToList();

        var findingsJson = JsonSerializer.Serialize(dedupedFindings);
        var evidence = new List<EvidenceArtifact>(commandEvidence)
        {
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, $"SQLi findings: {parameterName}", findingsJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["findingsJson"] = findingsJson,
            ["findingCount"] = dedupedFindings.Count.ToString(),
            ["isInjectable"] = (dedupedFindings.Count > 0).ToString().ToLowerInvariant(),
            ["requestFallbackUsed"] = requestFallbackUsed.ToString().ToLowerInvariant(),
            ["attemptCount"] = attempts.Count.ToString(),
            ["targetParameter"] = parameterName,
            ["targetUrl"] = urlTemplate,
            ["authHeaderUsed"] = (!string.IsNullOrWhiteSpace(authHeader)).ToString().ToLowerInvariant()
        };

        var summary = dedupedFindings.Count > 0
            ? $"sqlmap detected {dedupedFindings.Count} SQLi signal(s) for parameter '{parameterName}'."
            : anySuccess
                ? $"sqlmap tested parameter '{parameterName}' with no SQLi signals detected."
                : $"sqlmap failed for parameter '{parameterName}'.";
        if (anyTimedOut)
            summary += " At least one attempt timed out.";

        Logger.Info($"SqlmapSqlInjectionTool: {summary}", ids);

        if (allTimedOut)
            return BuildFailure(ToolRunStatus.Timeout, "sqlmap timed out for all attempts.", summary, ids, startedAt);

        if (dedupedFindings.Count > 0 || anySuccess)
            return BuildSuccess(evidence, summary, parsedData, [], [], ids, startedAt);

        return BuildTypedFailure(
            "NonZeroExit",
            "sqlmap could not execute successfully for this target.",
            string.Join("\n\n", attempts.Select(a => a.CombinedOutput)),
            ids,
            startedAt);
    }

    private async Task<SqlmapAttempt> ExecuteSqlmapAsync(
        bool runViaWsl,
        string sqlmapPath,
        string sqlmapArgs,
        int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        if (runViaWsl)
        {
            var wslArgs = $"-d kali-linux -u root -- {QuoteArg(sqlmapPath)} {sqlmapArgs}";
            var result = await ProcessRunner.RunAsync(
                new ProcessRunOptions("wsl.exe", wslArgs, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
                cancellationToken).ConfigureAwait(false);
            return new SqlmapAttempt(
                $"wsl.exe {wslArgs}",
                result.ExitCode,
                result.TimedOut,
                result.StdOut,
                result.StdErr);
        }

        var nativeResult = await ProcessRunner.RunAsync(
            new ProcessRunOptions(sqlmapPath, sqlmapArgs, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
            cancellationToken).ConfigureAwait(false);
        return new SqlmapAttempt(
            $"{sqlmapPath} {sqlmapArgs}",
            nativeResult.ExitCode,
            nativeResult.TimedOut,
            nativeResult.StdOut,
            nativeResult.StdErr);
    }

    private static string BuildPrimaryArguments(
        string urlTemplate,
        string parameterName,
        string method,
        string bodyTemplate,
        string cookieHeader,
        string authHeader,
        string? dbmsArg)
    {
        var args = new List<string>
        {
            "-u", QuoteArg(urlTemplate),
            "-p", QuoteArg(parameterName),
            "--batch",
            "--smart",
            "--level=2",
            "--risk=1",
            "--timeout=15",
            "--retries=0",
            "--threads=2",
            "--flush-session",
            "--disable-coloring"
        };

        if (!string.IsNullOrWhiteSpace(dbmsArg))
        {
            args.Add("--dbms");
            args.Add(QuoteArg(dbmsArg));
        }

        if (!string.IsNullOrWhiteSpace(bodyTemplate) &&
            method is "POST" or "PUT" or "PATCH" or "DELETE")
        {
            args.Add("--method");
            args.Add(method);
            args.Add("--data");
            args.Add(QuoteArg(bodyTemplate));
        }

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            args.Add("--cookie");
            args.Add(QuoteArg(cookieHeader));
        }
        if (!string.IsNullOrWhiteSpace(authHeader))
        {
            args.Add("--headers");
            args.Add(QuoteArg($"Authorization: {NormalizeAuthorizationHeader(authHeader)}"));
        }

        return string.Join(" ", args);
    }

    private static string BuildRequestFileArguments(
        string requestFilePath,
        string parameterName,
        string cookieHeader,
        string authHeader,
        string? dbmsArg)
    {
        var args = new List<string>
        {
            "-r", QuoteArg(requestFilePath),
            "-p", QuoteArg(parameterName),
            "--batch",
            "--smart",
            "--level=2",
            "--risk=1",
            "--timeout=15",
            "--retries=0",
            "--threads=2",
            "--flush-session",
            "--disable-coloring"
        };

        if (!string.IsNullOrWhiteSpace(dbmsArg))
        {
            args.Add("--dbms");
            args.Add(QuoteArg(dbmsArg));
        }

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            args.Add("--cookie");
            args.Add(QuoteArg(cookieHeader));
        }
        if (!string.IsNullOrWhiteSpace(authHeader))
        {
            args.Add("--headers");
            args.Add(QuoteArg($"Authorization: {NormalizeAuthorizationHeader(authHeader)}"));
        }

        return string.Join(" ", args);
    }

    private static string NormalizeAuthorizationHeader(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var trimmed = input.Trim();
        if (trimmed.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
            return trimmed["Authorization:".Length..].Trim();
        return trimmed;
    }

    private static bool TryBuildRequestFile(
        string urlTemplate,
        string method,
        string bodyTemplate,
        string headersText,
        string cookieHeader,
        out string requestFilePath,
        out string error)
    {
        requestFilePath = string.Empty;
        error = string.Empty;

        if (!TryBuildRawRequest(urlTemplate, method, bodyTemplate, headersText, cookieHeader, out var rawRequest, out error))
            return false;

        requestFilePath = Path.Combine(Path.GetTempPath(), $"rtfmv2-sqlmap-{Guid.NewGuid():N}.req");
        try
        {
            File.WriteAllText(requestFilePath, rawRequest);
            return true;
        }
        catch (Exception ex)
        {
            error = $"Failed to write sqlmap request file: {ex.Message}";
            requestFilePath = string.Empty;
            return false;
        }
    }

    private static bool TryBuildRawRequest(
        string urlTemplate,
        string method,
        string bodyTemplate,
        string headersText,
        string cookieHeader,
        out string rawRequest,
        out string error)
    {
        rawRequest = string.Empty;
        error = string.Empty;

        var baselineValue = Uri.EscapeDataString("1");
        var requestUrl = urlTemplate.Replace(InjectionPlaceholder, baselineValue, StringComparison.Ordinal);
        if (!Uri.TryCreate(requestUrl, UriKind.Absolute, out var requestUri))
        {
            error = "Cannot build request file: target URL is not a valid absolute URL.";
            return false;
        }

        if (!requestUri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
            !requestUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            error = "Cannot build request file for non-http(s) target.";
            return false;
        }

        var normalizedMethod = string.IsNullOrWhiteSpace(method)
            ? "GET"
            : method.Trim().ToUpperInvariant();
        var requestBody = string.Empty;
        if (!string.IsNullOrWhiteSpace(bodyTemplate) && normalizedMethod is not ("GET" or "HEAD" or "DELETE"))
            requestBody = bodyTemplate.Replace(InjectionPlaceholder, baselineValue, StringComparison.Ordinal);

        var headers = ParseHeadersText(headersText);
        headers["Host"] = requestUri.IsDefaultPort ? requestUri.Host : requestUri.Authority;
        if (!string.IsNullOrWhiteSpace(cookieHeader))
            headers["Cookie"] = cookieHeader.Trim();
        if (!headers.ContainsKey("User-Agent"))
            headers["User-Agent"] = "RTFMv2-Sqlmap/1.0";
        if (!headers.ContainsKey("Accept"))
            headers["Accept"] = "*/*";

        if (!string.IsNullOrWhiteSpace(requestBody))
        {
            if (!headers.ContainsKey("Content-Type"))
                headers["Content-Type"] = "application/x-www-form-urlencoded";
            headers["Content-Length"] = Encoding.UTF8.GetByteCount(requestBody).ToString();
        }
        else
        {
            headers.Remove("Content-Length");
        }

        var sb = new StringBuilder();
        var pathAndQuery = string.IsNullOrWhiteSpace(requestUri.PathAndQuery) ? "/" : requestUri.PathAndQuery;
        sb.Append(normalizedMethod).Append(' ').Append(pathAndQuery).Append(" HTTP/1.1\r\n");
        sb.Append("Host: ").Append(headers["Host"]).Append("\r\n");
        foreach (var header in headers
                     .Where(h => !h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase))
                     .OrderBy(h => h.Key, StringComparer.OrdinalIgnoreCase))
        {
            var value = header.Value.Replace("\r", string.Empty).Replace("\n", string.Empty);
            sb.Append(header.Key).Append(": ").Append(value).Append("\r\n");
        }
        sb.Append("\r\n");
        if (!string.IsNullOrWhiteSpace(requestBody))
            sb.Append(requestBody);

        rawRequest = sb.ToString();
        return true;
    }

    private static Dictionary<string, string> ParseHeadersText(string headersText)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(headersText))
            return headers;

        var inRequestSection = false;
        var hasSections = false;
        var lines = headersText.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
                continue;

            if (line.StartsWith("[request]", StringComparison.OrdinalIgnoreCase))
            {
                hasSections = true;
                inRequestSection = true;
                continue;
            }
            if (line.StartsWith("[response]", StringComparison.OrdinalIgnoreCase))
            {
                hasSections = true;
                inRequestSection = false;
                continue;
            }
            if (hasSections && !inRequestSection)
                continue;
            if (line.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                continue;

            var idx = line.IndexOf(':');
            if (idx <= 0)
                continue;
            var name = line[..idx].Trim();
            var value = line[(idx + 1)..].Trim();
            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(value))
                continue;
            if (!IsAllowedRequestHeader(name))
                continue;
            if (!headers.ContainsKey(name))
                headers[name] = value;
        }

        return headers;
    }

    private static bool IsAllowedRequestHeader(string headerName)
    {
        return !headerName.Equals("Host", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("Server", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("Date", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("Expires", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("ETag", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("Last-Modified", StringComparison.OrdinalIgnoreCase) &&
               !headerName.Equals("X-Powered-By", StringComparison.OrdinalIgnoreCase);
    }

    private static bool OutputSuggestsRequestFileFallback(string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return false;

        return output.Contains("all tested parameters do not appear to be injectable", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("does not seem to be injectable", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("might not be injectable", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("you have not declared cookie", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("include session cookie", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("anti-csrf", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("csrf token", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("redirect", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("401", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("403", StringComparison.OrdinalIgnoreCase);
    }

    private static List<SqlInjectionFinding> ParseFindings(string endpointUrl, string method, string parameterName, string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var lowered = output.ToLowerInvariant();
        var injectable = lowered.Contains("is vulnerable", StringComparison.Ordinal) ||
                         lowered.Contains("identified the following injection point", StringComparison.Ordinal);
        if (!injectable)
            return [];

        var dbms = "unknown";
        var dbmsMatch = DbmsRegex.Match(output);
        if (dbmsMatch.Success)
            dbms = dbmsMatch.Groups["dbms"].Value.Trim();

        var types = TypeRegex.Matches(output)
            .Select(m => m.Groups["type"].Value.Trim())
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (types.Count == 0)
            types.Add("sqlmap-detected");

        var payloads = PayloadRegex.Matches(output)
            .Select(m => m.Groups["payload"].Value.Trim())
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (payloads.Count == 0)
            payloads.Add("sqlmap-detected-payload");

        var findings = new List<SqlInjectionFinding>();
        foreach (var type in types.Take(5))
        {
            foreach (var payload in payloads.Take(5))
            {
                findings.Add(new SqlInjectionFinding(
                    EndpointUrl: endpointUrl,
                    HttpMethod: method,
                    ParameterName: parameterName,
                    Payload: payload,
                    Dbms: dbms,
                    Indicator: type,
                    Notes: "sqlmap reported injectable behavior for this parameter."));
            }
        }

        return findings;
    }

    private static string? NormalizeDbmsToSqlmapArg(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var normalized = raw.Trim().ToLowerInvariant();
        if (normalized.Contains("mssql") || normalized.Contains("sql server"))
            return "Microsoft SQL Server";
        if (normalized.Contains("mysql") || normalized.Contains("mariadb"))
            return "MySQL";
        if (normalized.Contains("postgres"))
            return "PostgreSQL";
        if (normalized.Contains("oracle"))
            return "Oracle";
        if (normalized.Contains("sqlite"))
            return "SQLite";

        return null;
    }

    private static string QuoteArg(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return "\"\"";
        if (!input.Contains('"') && !input.Contains(' ') && !input.Contains('\t'))
            return input;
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

    private sealed record SqlmapAttempt(
        string CommandLine,
        int ExitCode,
        bool TimedOut,
        string StdOut,
        string StdErr)
    {
        public bool Success => ExitCode == 0 && !TimedOut;
        public string CombinedOutput =>
            string.IsNullOrWhiteSpace(StdErr) ? StdOut : $"{StdOut}\n--- STDERR ---\n{StdErr}";

        public static SqlmapAttempt BuildError(string error) =>
            new("sqlmap", -1, false, string.Empty, error);
    }

    private sealed record SqlInjectionFinding(
        string EndpointUrl,
        string HttpMethod,
        string ParameterName,
        string Payload,
        string Dbms,
        string Indicator,
        string Notes);
}
