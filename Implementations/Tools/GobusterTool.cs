using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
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
/// Brute-forces web directories using gobuster.
/// Runs via WSL (kali-linux) on Windows, or natively on Linux.
/// All internal retry strategies (wildcard detection, cookie flag format) are preserved from AiLab.
/// Every attempt is captured as a Command evidence artifact with full stdout/stderr.
/// </summary>
public sealed class GobusterTool : ToolBase
{
    private const int    DefaultTimeoutSeconds = 120;
    private const string DefaultWordlistPath   = "/usr/share/wordlists/dirb/common.txt";

    public GobusterTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "gobuster-tool",
        Name:   "Gobuster Directory Brute-Force",
        Category: "reconnaissance",
        Description: "Brute-forces web directories and files using gobuster. " +
                     "Runs via WSL kali-linux on Windows. Handles wildcard responses and cookie flag variants automatically.",
        SupportedPlatforms: ["Windows (WSL)", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"]            = new("string", "Target base URL.", true),
            ["wordlist"]       = new("string", "Wordlist path in WSL/Linux filesystem.", false, DefaultWordlistPath),
            ["cookies"]        = new("string", "Cookie header value.", false),
            ["toolPath"]       = new("string", "Path to gobuster binary. Defaults to 'gobuster'.", false, "gobuster"),
            ["timeoutSeconds"] = new("int",    "Total execution timeout per attempt. Default 120s.", false, "120"),
            ["cookieMode"]     = new("string", "Cookie flag style: 'long' (--cookies) or 'short' (-c). Default 'long'.", false, "long")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["discoveredUrlsJson"] = "JSON array of discovered URL strings.",
            ["wordlist"]           = "Wordlist path used.",
            ["attemptCount"]       = "Number of execution attempts made.",
            ["executionMode"]      = "wsl-kali-root or native."
        },
        CommandTemplates: [
            new CommandTemplate("default", "Standard gobuster dir scan",
                "gobuster dir --url <url> -w <wordlist>",
                "gobuster dir --url {url} -w {wordlist}", new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url",      out var url);
        TryGetInput(request, "wordlist", out var wordlist);
        if (string.IsNullOrWhiteSpace(wordlist)) wordlist = DefaultWordlistPath;
        var runViaWsl = OperatingSystem.IsWindows();
        var args      = BuildArguments(new Uri(Uri.UriSchemeHttp + "://_placeholder"), wordlist, string.Empty, CookieArgumentMode.Long, null, null);
        var cmd       = runViaWsl ? $"wsl.exe -d kali-linux -u root -- gobuster {args}" : $"gobuster {args}";
        var desc      = $"[DRY-RUN] Would run: {cmd.Replace("_placeholder", url ?? "<url>")}";
        return Task.FromResult(new ToolRunResult(
            Metadata.ToolId, ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run description", desc)],
            desc, null, null, [], [], ["default"],
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, request.CorrelationIds));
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

        if (!Uri.TryCreate(url, UriKind.Absolute, out var baseUri))
            return BuildTypedFailure("InvalidUrl", $"Input 'url' is not a valid absolute URL: {url}", string.Empty, ids, startedAt);

        var runViaWsl      = OperatingSystem.IsWindows();
        var wordlist       = TryGetInput(request, "wordlist", out var wl) ? wl : DefaultWordlistPath;
        var gobusterPath   = ResolveToolPath(TryGetInput(request, "toolPath", out var tp) ? tp : null, "gobuster");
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

        Logger.Info($"GobusterTool: scanning {url} with wordlist {wordlist}", ids);

        var targets  = BuildTargetUris(baseUri, runViaWsl);
        var attempts = new List<InvocationAttempt>();

        foreach (var targetUri in targets)
        {
            await RunAttemptsForTargetAsync(
                targetUri, baseUri, runViaWsl, gobusterPath, wordlist,
                cookieHeader, timeoutSeconds, attempts, cancellationToken).ConfigureAwait(false);

            if (attempts.Any(a => a.Links.Count > 0))
                break;
        }

        if (attempts.Count == 0)
            return BuildTypedFailure("NonZeroExit", "Gobuster did not execute any attempts.", string.Empty, ids, startedAt);

        // Build Command artifacts for every attempt
        var commandArtifacts = attempts.Select((a, i) =>
            EvidenceArtifact.FromInlineData(ArtifactType.Command,
                $"gobuster attempt {i + 1}: {a.Command}",
                $"CMD: {a.Command}\nEXIT: {a.ExitCode} | TIMEDOUT: {a.TimedOut}\n--- STDOUT ---\n{a.Stdout}\n--- STDERR ---\n{a.Stderr}"))
            .ToList();

        var bestAttempt = SelectBestAttempt(attempts);
        var urlStrings  = bestAttempt.Links.Select(l => l.DiscoveredUrl).ToList();
        var payloadJson = JsonSerializer.Serialize(bestAttempt.Links);

        var allEvidence = new List<EvidenceArtifact>(commandArtifacts)
        {
            EvidenceArtifact.FromInlineData(ArtifactType.ParsedData, "Gobuster discovered links payload", payloadJson)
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
            ContextPatch.Set("gobuster_urls_found", bestAttempt.Links.Count.ToString())
        };

        // Classify the error type for the task-level retry logic
        if (attempts.All(a => a.ExitCode == -1 && !a.TimedOut &&
            (a.Stderr.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
             a.Stderr.Contains("executable file not found", StringComparison.OrdinalIgnoreCase) ||
             a.Stderr.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase))))
        {
            return BuildTypedFailure("BinaryNotFound",
                $"gobuster binary not found. Stderr: {FirstLineOrEmpty(attempts[0].Stderr)}",
                attempts[0].Stdout, ids, startedAt);
        }

        if (bestAttempt.TimedOut)
        {
            var rawOut = $"Gobuster timed out after {timeoutSeconds}s. Parsed {bestAttempt.Links.Count} path(s).";
            Logger.Info($"GobusterTool: {rawOut}", ids);
            if (bestAttempt.Links.Count == 0)
                return BuildTypedFailure("TimedOut", rawOut, bestAttempt.Stdout, ids, startedAt);
            return BuildSuccess(allEvidence, rawOut, parsedData, contextPatches, [], ids, startedAt);
        }

        // Check for cookie flag error (task may retry with "short" mode)
        var hasCookieFlagError = attempts.Any(a =>
            a.Stderr.Contains("unknown flag", StringComparison.OrdinalIgnoreCase) &&
            a.Stderr.Contains("--cookies",    StringComparison.OrdinalIgnoreCase));
        if (hasCookieFlagError && bestAttempt.Links.Count == 0)
        {
            return BuildTypedFailure("CookieFlagError",
                "gobuster does not support --cookies flag on this version. Use cookieMode=short to retry with -c.",
                bestAttempt.Stderr, ids, startedAt);
        }

        var success = bestAttempt.Links.Count > 0 || bestAttempt.ExitCode == 0;
        var rawOutput = success
            ? $"Gobuster completed (exit {bestAttempt.ExitCode}); discovered {bestAttempt.Links.Count} path(s)."
            : $"Gobuster completed (exit {bestAttempt.ExitCode}); discovered {bestAttempt.Links.Count} path(s). Error: {FirstLineOrEmpty(bestAttempt.Stderr)}";

        Logger.Info($"GobusterTool: {rawOutput}", ids);

        if (!success)
            return BuildTypedFailure("NonZeroExit", rawOutput, bestAttempt.Stdout, ids, startedAt);

        return BuildSuccess(allEvidence, rawOutput, parsedData, contextPatches, [], ids, startedAt);
    }

    // ── Attempt orchestration ─────────────────────────────────────────────────

    private static async Task RunAttemptsForTargetAsync(
        Uri targetUri, Uri canonicalBase, bool runViaWsl, string gobusterPath,
        string wordlist, string cookieHeader, int timeoutSeconds,
        ICollection<InvocationAttempt> attempts, CancellationToken ct)
    {
        var first = await RunSingleAttemptAsync(
            targetUri, canonicalBase, runViaWsl, gobusterPath, wordlist, cookieHeader,
            CookieArgumentMode.Long, null, null, timeoutSeconds, ct).ConfigureAwait(false);
        attempts.Add(first);

        await TryRunWildcardRetryAsync(first, targetUri, canonicalBase, runViaWsl, gobusterPath,
            wordlist, cookieHeader, CookieArgumentMode.Long, timeoutSeconds, attempts, ct).ConfigureAwait(false);

        if (RequiresShortCookieRetry(first, cookieHeader))
        {
            var shortCookie = await RunSingleAttemptAsync(
                targetUri, canonicalBase, runViaWsl, gobusterPath, wordlist, cookieHeader,
                CookieArgumentMode.Short, null, null, timeoutSeconds, ct).ConfigureAwait(false);
            attempts.Add(shortCookie);
            await TryRunWildcardRetryAsync(shortCookie, targetUri, canonicalBase, runViaWsl, gobusterPath,
                wordlist, cookieHeader, CookieArgumentMode.Short, timeoutSeconds, attempts, ct).ConfigureAwait(false);
        }
    }

    private static async Task TryRunWildcardRetryAsync(
        InvocationAttempt primary, Uri targetUri, Uri canonicalBase, bool runViaWsl,
        string gobusterPath, string wordlist, string cookieHeader, CookieArgumentMode cookieMode,
        int timeoutSeconds, ICollection<InvocationAttempt> attempts, CancellationToken ct)
    {
        if (primary.Links.Count > 0) return;
        var retryPlans = BuildWildcardRetryPlans(primary);
        foreach (var plan in retryPlans)
        {
            var retry = await RunSingleAttemptAsync(
                targetUri, canonicalBase, runViaWsl, gobusterPath, wordlist, cookieHeader,
                cookieMode, plan.ExcludeLength, plan.StatusCodesBlacklist, timeoutSeconds, ct).ConfigureAwait(false);
            attempts.Add(retry);
            if (retry.Links.Count > 0) break;
        }
    }

    private static async Task<InvocationAttempt> RunSingleAttemptAsync(
        Uri targetUri, Uri canonicalBase, bool runViaWsl, string gobusterPath,
        string wordlist, string cookieHeader, CookieArgumentMode cookieMode,
        int? excludeLength, string? statusCodesBlacklist, int timeoutSeconds, CancellationToken ct)
    {
        var args      = BuildArguments(targetUri, wordlist, cookieHeader, cookieMode, excludeLength, statusCodesBlacklist);
        var startInfo = BuildStartInfo(runViaWsl, gobusterPath, args);
        var stdout    = new StringBuilder();
        var stderr    = new StringBuilder();
        var command   = runViaWsl
            ? $"wsl.exe -d kali-linux -u root -- {QuoteArg(gobusterPath)} {args}"
            : $"{gobusterPath} {args}";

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
            var missing = runViaWsl ? "wsl.exe" : gobusterPath;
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
        var links     = ParseGobusterOutput(stdoutStr, targetUri, canonicalBase);

        return new InvocationAttempt(
            command,
            process.HasExited ? process.ExitCode : -1,
            timedOut, links, stdoutStr, stderrStr);
    }

    // ── Command building ──────────────────────────────────────────────────────

    private static string BuildArguments(
        Uri baseUri, string wordlist, string cookieHeader,
        CookieArgumentMode cookieMode, int? excludeLength, string? statusCodesBlacklist)
    {
        var args = new List<string>
        {
            "dir",
            "--url", QuoteArg(baseUri.AbsoluteUri),
            "-w",    QuoteArg(wordlist)
        };

        if (!string.IsNullOrWhiteSpace(cookieHeader))
        {
            args.Add(cookieMode == CookieArgumentMode.Short ? "-c" : "--cookies");
            args.Add(QuoteArg(cookieHeader));
        }

        if (excludeLength.HasValue && excludeLength.Value > 0)
        {
            args.Add("--exclude-length");
            args.Add(excludeLength.Value.ToString(CultureInfo.InvariantCulture));
        }

        if (!string.IsNullOrWhiteSpace(statusCodesBlacklist))
        {
            args.Add("--status-codes-blacklist");
            args.Add(QuoteArg(statusCodesBlacklist));
        }

        return string.Join(" ", args);
    }

    private static ProcessStartInfo BuildStartInfo(bool runViaWsl, string gobusterPath, string arguments)
    {
        if (runViaWsl)
        {
            return new ProcessStartInfo
            {
                FileName = "wsl.exe",
                Arguments = $"-d kali-linux -u root -- {QuoteArg(gobusterPath)} {arguments}",
                RedirectStandardOutput = true, RedirectStandardError = true,
                UseShellExecute = false, CreateNoWindow = true
            };
        }
        return new ProcessStartInfo
        {
            FileName = gobusterPath, Arguments = arguments,
            RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true
        };
    }

    // ── Output parsing ────────────────────────────────────────────────────────

    private static List<CrawlLinkPayload> ParseGobusterOutput(string stdout, Uri requestUri, Uri canonicalBase)
    {
        var links = new Dictionary<string, CrawlLinkPayload>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (!TryParseLine(line, requestUri, out var discoveredUri, out var statusCode)) continue;
            if (!SameOrigin(requestUri, discoveredUri)) continue;
            var rebased = RebaseUri(discoveredUri, requestUri, canonicalBase);
            var key = rebased.AbsoluteUri;
            if (!links.ContainsKey(key))
                links[key] = new CrawlLinkPayload(canonicalBase.AbsoluteUri, key, "gobuster", statusCode);
        }
        return links.Values.OrderBy(x => x.DiscoveredUrl, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static bool TryParseLine(string line, Uri baseUri, out Uri discoveredUri, out int statusCode)
    {
        discoveredUri = baseUri;
        statusCode    = 0;

        if (!line.Contains("(Status:", StringComparison.OrdinalIgnoreCase)) return false;
        var match = StatusLineRegex.Match(line);
        if (!match.Success) return false;

        var target = match.Groups["path"].Value.Trim();
        if (string.IsNullOrWhiteSpace(target)) return false;

        if (!Uri.TryCreate(target, UriKind.Absolute, out var abs))
        {
            if (!Uri.TryCreate(baseUri, target, out var rel)) return false;
            discoveredUri = rel;
        }
        else
        {
            discoveredUri = abs;
        }

        if (!discoveredUri.Scheme.Equals("http",  StringComparison.OrdinalIgnoreCase) &&
            !discoveredUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
            return false;

        _ = int.TryParse(match.Groups["status"].Value, out statusCode);
        discoveredUri = new UriBuilder(discoveredUri) { Fragment = string.Empty }.Uri;
        return true;
    }

    // ── Wildcard retry ────────────────────────────────────────────────────────

    private static IReadOnlyList<WildcardRetryPlan> BuildWildcardRetryPlans(InvocationAttempt attempt)
    {
        var excludeLength     = TryExtractWildcardExcludeLength(attempt);
        var wildcardStatusCode = TryExtractWildcardStatusCode(attempt);
        if (!excludeLength.HasValue && !wildcardStatusCode.HasValue) return [];

        var plans = new List<WildcardRetryPlan>();
        var seen  = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddPlan(int? el, int? sc)
        {
            var blacklist = sc.HasValue ? sc.Value.ToString(CultureInfo.InvariantCulture) : null;
            var key = $"{el?.ToString(CultureInfo.InvariantCulture) ?? "-"}|{blacklist ?? "-"}";
            if (seen.Add(key)) plans.Add(new WildcardRetryPlan(el, blacklist));
        }

        if (excludeLength.HasValue)  AddPlan(excludeLength.Value, null);
        if (wildcardStatusCode.HasValue) AddPlan(null, wildcardStatusCode.Value);
        if (excludeLength.HasValue && wildcardStatusCode.HasValue) AddPlan(excludeLength.Value, wildcardStatusCode.Value);
        return plans;
    }

    private static int? TryExtractWildcardExcludeLength(InvocationAttempt attempt)
    {
        var combined = string.Join("\n",
            new[] { attempt.Stderr, attempt.Stdout }.Where(s => !string.IsNullOrWhiteSpace(s)));
        if (!combined.Contains("Please exclude", StringComparison.OrdinalIgnoreCase)) return null;
        var m = WildcardLengthRegex.Match(combined);
        if (!m.Success || !int.TryParse(m.Groups["len"].Value, NumberStyles.Integer,
            CultureInfo.InvariantCulture, out var len) || len <= 0) return null;
        return len;
    }

    private static int? TryExtractWildcardStatusCode(InvocationAttempt attempt)
    {
        var combined = string.Join("\n",
            new[] { attempt.Stderr, attempt.Stdout }.Where(s => !string.IsNullOrWhiteSpace(s)));
        if (!combined.Contains("Please exclude", StringComparison.OrdinalIgnoreCase)) return null;
        var m = WildcardStatusRegex.Match(combined);
        if (!m.Success || !int.TryParse(m.Groups["status"].Value, NumberStyles.Integer,
            CultureInfo.InvariantCulture, out var sc) || sc < 100 || sc > 599) return null;
        return sc;
    }

    private static bool RequiresShortCookieRetry(InvocationAttempt attempt, string cookieHeader) =>
        !string.IsNullOrWhiteSpace(cookieHeader) &&
        attempt.ExitCode != 0 &&
        attempt.Stderr.Contains("unknown flag",  StringComparison.OrdinalIgnoreCase) &&
        attempt.Stderr.Contains("--cookies",     StringComparison.OrdinalIgnoreCase);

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
        var candidates = new List<Uri> { baseUri };
        var seen       = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { baseUri.AbsoluteUri };

        if (runViaWsl && IsLoopbackHost(baseUri.Host))
        {
            TryAddHost(baseUri, "host.docker.internal", candidates, seen);
            foreach (var ip in GetLocalIpv4Candidates())
                TryAddHost(baseUri, ip, candidates, seen);
        }

        var targets    = new List<Uri>();
        var targetSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in candidates)
            foreach (var v in ExpandGobusterTargetVariants(c))
                if (targetSeen.Add(v.AbsoluteUri))
                    targets.Add(v);
        return targets;
    }

    private static void TryAddHost(Uri baseUri, string host, ICollection<Uri> list, ISet<string> seen)
    {
        try
        {
            var u = new UriBuilder(baseUri) { Host = host }.Uri;
            if (seen.Add(u.AbsoluteUri)) list.Add(u);
        }
        catch { }
    }

    private static IReadOnlyList<Uri> ExpandGobusterTargetVariants(Uri candidate)
    {
        var cleaned = RemoveQueryAndFragment(candidate);
        var dirTarget = ToDirectorySeedTarget(cleaned);
        if (dirTarget.AbsoluteUri.Equals(cleaned.AbsoluteUri, StringComparison.OrdinalIgnoreCase))
            return [cleaned];
        return [dirTarget, cleaned];
    }

    private static Uri RemoveQueryAndFragment(Uri uri) =>
        new UriBuilder(uri) { Query = string.Empty, Fragment = string.Empty }.Uri;

    private static Uri ToDirectorySeedTarget(Uri uri)
    {
        var path = string.IsNullOrWhiteSpace(uri.AbsolutePath) ? "/" : uri.AbsolutePath;
        if (path.EndsWith("/", StringComparison.Ordinal)) return uri;
        var segment = path[(path.LastIndexOf('/') + 1)..];
        if (segment.Contains('.', StringComparison.Ordinal))
        {
            var lastSlash = path.LastIndexOf('/');
            var parentPath = lastSlash <= 0 ? "/" : path[..(lastSlash + 1)];
            return new UriBuilder(uri) { Path = parentPath, Query = string.Empty, Fragment = string.Empty }.Uri;
        }
        return new UriBuilder(uri) { Path = $"{path}/", Query = string.Empty, Fragment = string.Empty }.Uri;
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

    private static readonly Regex StatusLineRegex = new(
        @"^(?:\[\+\]\s+)?(?:Found:\s*)?(?<path>https?://\S+|/\S*)\s+\(Status:\s*(?<status>\d+)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex WildcardLengthRegex = new(
        @"(?:\(\s*)?(?:Len(?:gth)?|Size)\s*:\s*(?<len>\d+)(?:\s*\))?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex WildcardStatusRegex = new(
        @"=>\s*(?<status>\d{3})\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // ── Private types ─────────────────────────────────────────────────────────

    private sealed record CrawlLinkPayload(
        string SourceUrl, string DiscoveredUrl, string DiscoveryMethod, int HttpStatusCode);

    private sealed record InvocationAttempt(
        string Command, int ExitCode, bool TimedOut,
        IReadOnlyList<CrawlLinkPayload> Links, string Stdout, string Stderr);

    private sealed record WslFileCheckResult(bool Exists, string? Error);
    private sealed record WildcardRetryPlan(int? ExcludeLength, string? StatusCodesBlacklist);

    private enum CookieArgumentMode { Long, Short }
}
