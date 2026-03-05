using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;
using RTFMv2.Core.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Enumerates subdomains using Sublist3r.
/// Fallback tool when subfinder fails.
/// </summary>
public sealed class Sublist3rSubdomainTool : ToolBase
{
    private const int DefaultTimeoutSeconds = 240;
    private static readonly Regex DomainRegex = new(
        @"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$",
        RegexOptions.Compiled);

    public Sublist3rSubdomainTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "sublist3r-subdomain-tool",
        Name: "Sublist3r Subdomain Tool",
        Category: "reconnaissance",
        Description: "Enumerates subdomains for a target domain using Sublist3r.",
        SupportedPlatforms: ["Windows (WSL)", "Linux"],
        Impact: ImpactLevel.Passive,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["domain"] = new("string", "Target root domain (e.g., example.com).", true),
            ["sublist3rPath"] = new("string", "Path to sublist3r binary (default: sublist3r).", false, "sublist3r"),
            ["timeoutSeconds"] = new("int", "Timeout in seconds (default: 240).", false, "240")
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["subdomainsJson"] = "JSON array of discovered subdomains.",
            ["subdomainCount"] = "Count of discovered subdomains.",
            ["targetDomain"] = "The domain that was enumerated."
        },
        CommandTemplates:
        [
            new CommandTemplate(
                "default",
                "sublist3r domain enumeration",
                "sublist3r -d <domain>",
                "sublist3r -d {domain} -t 25",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "domain", out var domain);
        var description = $"[DRY-RUN] Would run sublist3r to enumerate subdomains for '{domain}'.";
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

        if (!TryGetInput(request, "domain", out var domain))
            return BuildTypedFailure("MissingDomain", "Required input 'domain' is missing.", string.Empty, ids, startedAt);

        domain = NormalizeDomain(domain);
        if (!IsValidDomain(domain))
            return BuildTypedFailure("InvalidDomain", $"Input 'domain' is not a valid root domain: {domain}", string.Empty, ids, startedAt);

        var timeoutSeconds = GetBoundedInt(request, "timeoutSeconds", DefaultTimeoutSeconds, 10, 1800);
        var runViaWsl = OperatingSystem.IsWindows();

        var toolPath = request.Inputs.TryGetValue("sublist3rPath", out var configuredPath) &&
                       !string.IsNullOrWhiteSpace(configuredPath)
            ? configuredPath.Trim()
            : "sublist3r";

        if (!runViaWsl)
        {
            // Installer does "already installed?" checks as part of EnsureInstalledAsync.
            toolPath = await Sublist3rInstaller.EnsureInstalledAsync().ConfigureAwait(false);
        }

        var toolArgs = BuildArguments(domain);
        var (executable, executableArgs, commandLine) = BuildExecution(runViaWsl, toolPath, toolArgs);

        var processResult = await ProcessRunner.RunAsync(
            new ProcessRunOptions(executable, executableArgs, Directory.GetCurrentDirectory(), TimeSpan.FromSeconds(timeoutSeconds)),
            cancellationToken).ConfigureAwait(false);

        var subdomains = ParseSubdomains(processResult.CombinedOutput, domain);
        var subdomainsJson = JsonSerializer.Serialize(subdomains);

        var evidence = new List<EvidenceArtifact>
        {
            EvidenceArtifact.FromInlineData(
                ArtifactType.Command,
                $"sublist3r attempt 1: {commandLine}",
                $"CMD: {commandLine}\nEXIT: {processResult.ExitCode} | TIMEDOUT: {processResult.TimedOut}\n--- STDOUT ---\n{processResult.StdOut}\n--- STDERR ---\n{processResult.StdErr}"),
            EvidenceArtifact.FromInlineData(
                ArtifactType.ParsedData,
                $"Subdomains: {domain}",
                subdomainsJson)
        };

        var parsedData = new Dictionary<string, string>
        {
            ["subdomainsJson"] = subdomainsJson,
            ["subdomainCount"] = subdomains.Count.ToString(),
            ["targetDomain"] = domain
        };

        if (processResult.TimedOut)
        {
            return new ToolRunResult(
                Metadata.ToolId,
                ToolRunStatus.Timeout,
                evidence,
                processResult.CombinedOutput,
                parsedData,
                new ToolRunError("TimedOut", "sublist3r timed out.", null),
                [],
                [],
                [],
                startedAt,
                DateTimeOffset.UtcNow,
                ids);
        }

        var summary = $"sublist3r found {subdomains.Count} subdomain(s) for '{domain}'.";
        if (processResult.Success)
            return BuildSuccess(evidence, summary, parsedData, [], [], ids, startedAt);

        return new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Failed,
            evidence,
            processResult.CombinedOutput,
            parsedData,
            new ToolRunError("NonZeroExit", "sublist3r exited with a non-zero status.", FirstLineOrEmpty(processResult.StdErr)),
            [],
            [],
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            ids);
    }

    private static string BuildArguments(string domain) =>
        string.Join(" ", new[] { "-d", QuoteArg(domain), "-t", "25" });

    private static (string Executable, string Arguments, string CommandLine) BuildExecution(
        bool runViaWsl,
        string toolPath,
        string toolArgs)
    {
        if (runViaWsl)
        {
            var args = $"-d kali-linux -u root -- {QuoteArg(toolPath)} {toolArgs}";
            return ("wsl.exe", args, $"wsl.exe {args}");
        }

        return (toolPath, toolArgs, $"{toolPath} {toolArgs}");
    }

    private static List<string> ParseSubdomains(string output, string targetDomain)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var cleaned = StripAnsiCodes(output);
        var suffix = "." + targetDomain.ToLowerInvariant();
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var line in cleaned.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = line.Trim().TrimEnd('.');
            if (!IsValidDomain(trimmed))
                continue;

            var lower = trimmed.ToLowerInvariant();
            if (lower.Equals(targetDomain, StringComparison.OrdinalIgnoreCase) || lower.EndsWith(suffix, StringComparison.Ordinal))
                set.Add(lower);
        }

        return set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string StripAnsiCodes(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        var cleaned = input;
        cleaned = Regex.Replace(cleaned, @"\\u001b\[\d+m", string.Empty);
        cleaned = Regex.Replace(cleaned, @"\\u001b", string.Empty);
        cleaned = Regex.Replace(cleaned, @"\[\d+m", string.Empty);
        cleaned = Regex.Replace(cleaned, @"\x1b\[\d+m", string.Empty);
        cleaned = Regex.Replace(cleaned, @"\x1b", string.Empty);
        return cleaned;
    }

    private static string NormalizeDomain(string raw)
    {
        var trimmed = raw.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return (uri.Host ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();

        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed
                .Replace("http://", string.Empty, StringComparison.OrdinalIgnoreCase)
                .Replace("https://", string.Empty, StringComparison.OrdinalIgnoreCase)
                .Split('/', StringSplitOptions.RemoveEmptyEntries)[0]
                .Trim()
                .TrimEnd('.')
                .ToLowerInvariant();
        }

        return trimmed.TrimEnd('.').ToLowerInvariant();
    }

    private static bool IsValidDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return false;
        if (IPAddress.TryParse(domain, out _))
            return false;
        return DomainRegex.IsMatch(domain);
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
        if (!input.Contains('"') && !input.Contains(' ') && !input.Contains('\t'))
            return input;
        return $"\"{input.Replace("\\", "\\\\").Replace("\"", "\\\"")}\"";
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
        var domain = request.Inputs.TryGetValue("domain", out var d) ? d : string.Empty;
        return $"tool={Metadata.ToolId}; domain={domain}";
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
}
