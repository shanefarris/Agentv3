using System.ComponentModel;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Brute-forces web directories using dirb.
/// Runs via WSL (kali-linux) on Windows, or natively on Linux.
/// Every attempt is captured as a Command evidence artifact with full stdout/stderr.
/// </summary>
public sealed class DirbTool : ToolBase
{
    private const int    DefaultTimeoutSeconds = 120;
    private const string DefaultWordlistPath   = "/usr/share/wordlists/dirb/common.txt";

    public DirbTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "dirb-tool",
        Name:   "Dirb Directory Brute-Force",
        Category: "reconnaissance",
        Description: "Brute-forces web directories and files using dirb. " +
                     "Runs via WSL kali-linux on Windows. Supports cookie injection via -H header flag.",
        SupportedPlatforms: ["Windows (WSL)", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"]            = new("string", "Target base URL.", true),
            ["wordlist"]       = new("string", "Wordlist path in WSL/Linux filesystem.", false, DefaultWordlistPath),
            ["cookies"]        = new("string", "Cookie header value.", false),
            ["toolPath"]       = new("string", "Path to dirb binary. Defaults to 'dirb'.", false, "dirb"),
            ["timeoutSeconds"] = new("int",    "Total execution timeout. Default 120s.", false, "120")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["discoveredUrlsJson"] = "JSON array of discovered URL strings.",
            ["wordlist"]           = "Wordlist path used.",
            ["attemptCount"]       = "Number of execution attempts made.",
            ["executionMode"]      = "wsl-kali-root or native."
        },
        CommandTemplates: [
            new CommandTemplate("default", "Standard dirb scan",
                "dirb <url> <wordlist> -S",
                "dirb {url} {wordlist} -S", new Dictionary<string, string>())
        ]);

    protected override async Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        if (!TryGetInput(request, "url", out var url))
            return BuildTypedFailure("MissingUrl", "Required input 'url' is missing.", string.Empty, ids, startedAt);

        if (!Uri.TryCreate(url, UriKind.Absolute, out var baseUri))
            return BuildTypedFailure("InvalidUrl", $"Input 'url' is not a valid absolute URL: {url}", string.Empty, ids, startedAt);

        var runViaWsl      = OperatingSystem.IsWindows();
        var wordlist       = TryGetInput(request, "wordlist", out var wl) ? wl : DefaultWordlistPath;
        var dirbPath       = ResolveToolPath(TryGetInput(request, "toolPath", out var tp) ? tp : null, "dirb");
        var cookieHeader   = TryGetInput(request, "cookies",  out var ck) ? ck : string.Empty;
        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 10, 600);

        // Check wordlist existence before attempting execution
        if (runViaWsl)
        {
            var wslCheck = await TryWslFileExistsAsync(wordlist, cancellationToken).ConfigureAwait(false);
            if (!wslCheck.Exists)
            {
                var detail = string.IsNullOrWhiteSpace(wslCheck.Error) ? string.Empty : $" ({wslCheck.Error})";
                return BuildTypedFailure("WordlistNotFound",
                    $"WSL wordlist not found: {wordlist}{detail}", string.Empty, ids, startedAt);
            }
        }
        else if (!File.Exists(wordlist))
        {
            return BuildTypedFailure("WordlistNotFound",
                $"Wordlist file does not exist: {wordlist}", string.Empty, ids, startedAt);
        }

        Logger.Info($"DirbTool: scanning {url} with wordlist {wordlist}", ids);

        var targets  = BuildTargetUris(baseUri, runViaWsl);
        var attempts = new List<InvocationAttempt>();

        foreach (var targetUri in targets)
        {
            var attempt = await RunSingleAttemptAsync(
                targetUri, baseUri, runViaWsl, dirbPath, wordlist,
                cookieHeader, timeoutSeconds, cancellationToken).ConfigureAwait(false);
            attempts.Add(attempt);

            if (attempt.Links.Count > 0)
                break;
        }

        if (attempts.Count == 0)
            return BuildTypedFailure("NonZeroExit", "dirb did not execute any attempts.", string.Empty, ids, startedAt);

        // Build Command artifacts for every attempt
        var commandArtifacts = attempts.Select((a, i) =>
            EvidenceArtifact.FromInlineData(ArtifactType.Command,
                $"dirb attempt {i + 1}: {a.Command}",
                $"CMD: {a.Command}\nEXIT: {a.ExitCode} | TIMEDOUT: {a.TimedOut}\n--- STDOUT ---\n{a.Stdout}\n--- STDERR ---\n{a.Stderr}"))
            .ToList();

        var bestAttempt = SelectBestAttempt(attempts);
        var urlStrings  = bestAttempt.Links.Select(l => l.DiscoveredUrl).ToList();
        var payloadJson = JsonSerializer.Serialize(bestAttempt.Links);

        var allEvidence = new List<EvidenceArtifact>(commandArtifacts)
        {
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, "Dirb discovered links payload", payloadJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["discoveredUrlsJson"] = JsonSerializer.Serialize(urlStrings),
            ["wordlist"]           = wordlist,
            ["attemptCount"]       = attempts.Count.ToString(),
            ["executionMode"]      = runViaWsl ? "wsl-kali-root" : "native"
        };

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("dirb_urls_found", bestAttempt.Links.Count.ToString())
        };

        // Classify error type for task-level retry decisions
        if (attempts.All(a => a.ExitCode == -1 && !a.TimedOut &&
            (a.Stderr.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
             a.Stderr.Contains("executable file not found", StringComparison.OrdinalIgnoreCase) ||
             a.Stderr.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase))))
        {
            return BuildTypedFailure("BinaryNotFound",
                $"dirb binary not found. Stderr: {FirstLineOrEmpty(attempts[0].Stderr)}",
                attempts[0].Stdout, ids, startedAt);
        }

        if (bestAttempt.TimedOut)
        {
            var rawOut = $"dirb timed out after {timeoutSeconds}s. Parsed {bestAttempt.Links.Count} path(s).";
            Logger.Info($"DirbTool: {rawOut}", ids);
            if (bestAttempt.Links.Count == 0)
                return BuildTypedFailure("TimedOut", rawOut, bestAttempt.Stdout, ids, startedAt);
            return BuildSuccess(allEvidence, rawOut, parsedData, contextPatches, [], ids, startedAt);
        }

        var success = bestAttempt.Links.Count > 0 || bestAttempt.ExitCode == 0;
        var rawOutput = success
            ? $"dirb completed (exit {bestAttempt.ExitCode}); discovered {bestAttempt.Links.Count} path(s)."
            : $"dirb completed (exit {bestAttempt.ExitCode}); discovered {bestAttempt.Links.Count} path(s). Error: {FirstLineOrEmpty(bestAttempt.Stderr)}";

        Logger.Info($"DirbTool: {rawOutput}", ids);

        if (!success)
            return BuildTypedFailure("NonZeroExit", rawOutput, bestAttempt.Stdout, ids, startedAt);

        return BuildSuccess(allEvidence, rawOutput, parsedData, contextPatches, [], ids, startedAt);
    }

    // ── Single attempt ────────────────────────────────────────────────────────

    private static async Task<InvocationAttempt> RunSingleAttemptAsync(
        Uri targetUri, Uri canonicalBase, bool runViaWsl, string dirbPath,
        string wordlist, string cookieHeader, int timeoutSeconds, CancellationToken ct)
    {
        var args      = BuildArguments(targetUri, wordlist, cookieHeader);
        var startInfo = BuildStartInfo(runViaWsl, dirbPath, args);
        var stdout    = new StringBuilder();
        var stderr    = new StringBuilder();
        var command   = runViaWsl
            ? $"wsl.exe -d kali-linux -u root -- {QuoteArg(dirbPath)} {args}"
            : $"{dirbPath} {args}";

        using var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) stdout.AppendLine(e.Data); };
        process.ErrorDataReceived  += (_, e) => { if (e.Data is not null) stderr.AppendLine(e.Data); };

        try
        {
            if (!process.Start())
                return new InvocationAttempt(command, -1, false, [], string.Empty, "Process did not start.");
        }
        catch (Exception ex) when (ex is Win32Exception or FileNotFoundException)
        {
            var missing = runViaWsl ? "wsl.exe" : dirbPath;
            return new InvocationAttempt(command, -1, false, [], string.Empty, $"Execution binary not found: {missing}");
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        var timedOut = false;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        try { await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { timedOut = true; TryKill(process); }

        var stdoutStr = stdout.ToString();
        var stderrStr = stderr.ToString().Trim();
        var links     = ParseDirbOutput(stdoutStr, targetUri, canonicalBase);

        return new InvocationAttempt(
            command,
            process.HasExited ? process.ExitCode : -1,
            timedOut, links, stdoutStr, stderrStr);
    }

    // ── Command building ──────────────────────────────────────────────────────

    private static string BuildArguments(Uri baseUri, string wordlist, string cookieHeader)
    {
        // dirb uses positional args: <uri> <wordlist> -S [options]
        var args = new List<string>
        {
            QuoteArg(baseUri.AbsoluteUri),
            QuoteArg(wordlist),
            "-S"
        };

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            args.Add("-H");
            args.Add(QuoteArg($"Cookie: {cookieHeader}"));
        }

        return string.Join(" ", args);
    }

    private static ProcessStartInfo BuildStartInfo(bool runViaWsl, string dirbPath, string arguments)
    {
        if (runViaWsl)
        {
            return new ProcessStartInfo
            {
                FileName = "wsl.exe",
                Arguments = $"-d kali-linux -u root -- {QuoteArg(dirbPath)} {arguments}",
                RedirectStandardOutput = true, RedirectStandardError = true,
                UseShellExecute = false, CreateNoWindow = true
            };
        }
        return new ProcessStartInfo
        {
            FileName = dirbPath, Arguments = arguments,
            RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true
        };
    }

    // ── Output parsing ────────────────────────────────────────────────────────

    private static List<CrawlLinkPayload> ParseDirbOutput(string stdout, Uri requestUri, Uri canonicalBase)
    {
        var links = new Dictionary<string, CrawlLinkPayload>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line)) continue;

            if (!TryParseLine(line, requestUri, out var discoveredUri, out var statusCode)) continue;
            if (!SameOrigin(requestUri, discoveredUri)) continue;

            var rebased = RebaseUri(discoveredUri, requestUri, canonicalBase);
            var key = rebased.AbsoluteUri;
            if (!links.ContainsKey(key))
                links[key] = new CrawlLinkPayload(canonicalBase.AbsoluteUri, key, "dirb", statusCode);
        }
        return links.Values.OrderBy(x => x.DiscoveredUrl, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static bool TryParseLine(string line, Uri baseUri, out Uri discoveredUri, out int statusCode)
    {
        discoveredUri = baseUri;
        statusCode    = 0;

        if (TryParseResultLine(line, out discoveredUri, out statusCode))
            return true;

        if (TryParseDirectoryLine(line, out discoveredUri))
        {
            statusCode = 0;
            return true;
        }

        return false;
    }

    private static bool TryParseResultLine(string line, out Uri discoveredUri, out int statusCode)
    {
        discoveredUri = new Uri("http://localhost/");
        statusCode    = 0;

        var m = ResultLineRegex.Match(line);
        if (!m.Success) return false;

        var rawUrl = m.Groups["url"].Value.Trim();
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var parsed)) return false;
        if (!int.TryParse(m.Groups["status"].Value, out statusCode)) statusCode = 0;

        discoveredUri = new UriBuilder(parsed) { Fragment = string.Empty }.Uri;
        return true;
    }

    private static bool TryParseDirectoryLine(string line, out Uri discoveredUri)
    {
        discoveredUri = new Uri("http://localhost/");

        var m = DirectoryLineRegex.Match(line);
        if (!m.Success) return false;

        var rawUrl = m.Groups["url"].Value.Trim();
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var parsed)) return false;

        discoveredUri = new UriBuilder(parsed) { Fragment = string.Empty }.Uri;
        return true;
    }

    // ── Best-attempt selection ────────────────────────────────────────────────

    private static InvocationAttempt SelectBestAttempt(IReadOnlyList<InvocationAttempt> attempts)
    {
        var byLinks = attempts.Where(a => a.Links.Count > 0).OrderByDescending(a => a.Links.Count).FirstOrDefault();
        if (byLinks is not null) return byLinks;
        return attempts.FirstOrDefault(a => a.ExitCode == 0) ?? attempts[^1];
    }

    // ── WSL file check ────────────────────────────────────────────────────────

    private static async Task<WslFileCheckResult> TryWslFileExistsAsync(string path, CancellationToken ct)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "wsl.exe",
                Arguments = $"-d kali-linux -u root -- test -f {QuoteArg(path)}",
                RedirectStandardError = true, RedirectStandardOutput = true,
                UseShellExecute = false, CreateNoWindow = true
            }
        };

        try { if (!process.Start()) return new WslFileCheckResult(false, "WSL test command could not start."); }
        catch (Exception ex) when (ex is Win32Exception or FileNotFoundException)
            { return new WslFileCheckResult(false, "wsl.exe not found."); }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));
        try { await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { TryKill(process); return new WslFileCheckResult(false, "Timed out checking WSL wordlist."); }

        if (process.ExitCode == 0) return new WslFileCheckResult(true, null);
        var errText = await process.StandardError.ReadToEndAsync().ConfigureAwait(false);
        return new WslFileCheckResult(false,
            string.IsNullOrWhiteSpace(errText) ? "File not found in WSL distro." : FirstLineOrEmpty(errText));
    }

    // ── URI helpers ───────────────────────────────────────────────────────────

    private static List<Uri> BuildTargetUris(Uri baseUri, bool runViaWsl)
    {
        var targets = new List<Uri> { baseUri };
        var seen    = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { baseUri.AbsoluteUri };

        if (!runViaWsl || !IsLoopbackHost(baseUri.Host))
            return targets;

        try
        {
            var bridgeUri = new UriBuilder(baseUri) { Host = "host.docker.internal" }.Uri;
            if (seen.Add(bridgeUri.AbsoluteUri)) targets.Add(bridgeUri);
        }
        catch { }

        foreach (var ip in GetLocalIpv4Candidates())
        {
            try
            {
                var ipUri = new UriBuilder(baseUri) { Host = ip }.Uri;
                if (seen.Add(ipUri.AbsoluteUri)) targets.Add(ipUri);
            }
            catch { }
        }

        return targets;
    }

    private static bool IsLoopbackHost(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("::1",       StringComparison.OrdinalIgnoreCase);

    private static IReadOnlyList<string> GetLocalIpv4Candidates()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;

                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var addr = ua.Address.ToString();
                    if (!string.IsNullOrWhiteSpace(addr) && !addr.StartsWith("169.254.", StringComparison.Ordinal))
                        result.Add(addr);
                }
            }
        }
        catch { }
        return result.ToList();
    }

    private static Uri RebaseUri(Uri discovered, Uri requestUri, Uri canonicalBase)
    {
        if (SameOrigin(requestUri, canonicalBase)) return discovered;
        return new UriBuilder(canonicalBase)
        {
            Path     = discovered.AbsolutePath,
            Query    = discovered.Query.TrimStart('?'),
            Fragment = string.Empty
        }.Uri;
    }

    private static bool SameOrigin(Uri left, Uri right) =>
        string.Equals(left.Scheme, right.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.Host,   right.Host,   StringComparison.OrdinalIgnoreCase) &&
        left.Port == right.Port;

    // ── Small helpers ─────────────────────────────────────────────────────────

    private static string ResolveToolPath(string? configured, string fallback)
    {
        if (string.IsNullOrWhiteSpace(configured)) return fallback;
        var trimmed = configured.Trim().Trim('"', '\'');
        if (string.IsNullOrWhiteSpace(trimmed)) return fallback;
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
            (uri.Scheme.Equals(Uri.UriSchemeHttp,  StringComparison.OrdinalIgnoreCase) ||
             uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            return fallback;
        return trimmed;
    }

    private static int GetBoundedInt(ToolRunRequest request, string key, int fallback, int min, int max)
    {
        if (!request.Inputs.TryGetValue(key, out var raw) || !int.TryParse(raw, out var v))
            return fallback;
        return Math.Clamp(v, min, max);
    }

    private static string FirstLineOrEmpty(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var line = value.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                       .FirstOrDefault()?.Trim();
        if (string.IsNullOrWhiteSpace(line)) return string.Empty;
        return line.Length <= 220 ? line : line[..220];
    }

    private static string QuoteArg(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) return "\"\"";
        if (!input.Contains('"') && !input.Contains(' ') && !input.Contains('\t')) return input;
        return $"\"{input.Replace("\\", "\\\\").Replace("\"", "\\\"")}\"";
    }

    private static void TryKill(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
    }

    private ToolRunResult BuildTypedFailure(
        string errorType, string message, string rawOutput,
        CorrelationIds ids, DateTimeOffset startedAt, string? likelyCause = null) =>
        new(Metadata.ToolId, ToolRunStatus.Failed, [], rawOutput, null,
            new ToolRunError(errorType, message, likelyCause),
            [], [], [], startedAt, DateTimeOffset.UtcNow, ids);

    // ── Regex ─────────────────────────────────────────────────────────────────

    private static readonly Regex ResultLineRegex = new(
        @"^\+\s*(?<url>https?://\S+)\s+\(CODE:(?<status>\d+)\|SIZE:\d+\)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex DirectoryLineRegex = new(
        @"^==>\s*DIRECTORY:\s*(?<url>https?://\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // ── Private types ─────────────────────────────────────────────────────────

    private sealed record CrawlLinkPayload(
        string SourceUrl, string DiscoveredUrl, string DiscoveryMethod, int HttpStatusCode);

    private sealed record InvocationAttempt(
        string Command, int ExitCode, bool TimedOut,
        IReadOnlyList<CrawlLinkPayload> Links, string Stdout, string Stderr);

    private sealed record WslFileCheckResult(bool Exists, string? Error);
}
