using System.Diagnostics;
using System.Text;

namespace RTFMv2.Agents.Infrastructure;

/// <summary>
/// Executes OS-level processes in a controlled, auditable way.
/// Supports working directory, environment variable injection, timeout,
/// cancellation, and full stdout/stderr capture.
/// </summary>
public sealed class ProcessRunner
{
    /// <summary>
    /// Runs an OS command and returns the captured result.
    /// </summary>
    public async Task<ProcessRunResult> RunAsync(
        ProcessRunOptions options,
        CancellationToken cancellationToken = default)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var stdout = new StringBuilder();
        var stderr = new StringBuilder();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(options.Timeout);

        var startInfo = new ProcessStartInfo
        {
            FileName = options.Executable,
            Arguments = options.Arguments,
            WorkingDirectory = options.WorkingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        foreach (var kv in options.EnvironmentVariables)
        {
            startInfo.EnvironmentVariables[kv.Key] = kv.Value;
        }

        using var process = new Process { StartInfo = startInfo };

        var outputTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var errorTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) { outputTcs.TrySetResult(true); return; }
            lock (stdout) stdout.AppendLine(e.Data);
        };

        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null) { errorTcs.TrySetResult(true); return; }
            lock (stderr) stderr.AppendLine(e.Data);
        };

        try
        {
            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            await Task.WhenAll(
                process.WaitForExitAsync(cts.Token),
                outputTcs.Task,
                errorTcs.Task).ConfigureAwait(false);

            return new ProcessRunResult(
                ExitCode: process.ExitCode,
                StdOut: stdout.ToString(),
                StdErr: stderr.ToString(),
                TimedOut: false,
                StartedAt: startedAt,
                CompletedAt: DateTimeOffset.UtcNow,
                CommandLine: $"{options.Executable} {options.Arguments}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKillProcess(process);
            return new ProcessRunResult(
                ExitCode: -1,
                StdOut: stdout.ToString(),
                StdErr: stderr.ToString(),
                TimedOut: true,
                StartedAt: startedAt,
                CompletedAt: DateTimeOffset.UtcNow,
                CommandLine: $"{options.Executable} {options.Arguments}");
        }
        catch (Exception ex)
        {
            TryKillProcess(process);
            return new ProcessRunResult(
                ExitCode: -1,
                StdOut: stdout.ToString(),
                StdErr: $"Process launch failed: {ex.Message}",
                TimedOut: false,
                StartedAt: startedAt,
                CompletedAt: DateTimeOffset.UtcNow,
                CommandLine: $"{options.Executable} {options.Arguments}");
        }
    }

    private static void TryKillProcess(Process process)
    {
        try { process.Kill(entireProcessTree: true); } catch { }
    }
}

/// <summary>Options for a single process execution.</summary>
public sealed record ProcessRunOptions(
    string Executable,
    string Arguments,
    string WorkingDirectory,
    TimeSpan Timeout,
    IReadOnlyDictionary<string, string>? EnvironmentVariables = null)
{
    public IReadOnlyDictionary<string, string> EnvironmentVariables { get; init; } =
        EnvironmentVariables ?? new Dictionary<string, string>();
}

/// <summary>Captured result of a single process execution.</summary>
public sealed record ProcessRunResult(
    int ExitCode,
    string StdOut,
    string StdErr,
    bool TimedOut,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    string CommandLine)
{
    public bool Success => ExitCode == 0 && !TimedOut;

    public string CombinedOutput => string.IsNullOrWhiteSpace(StdErr)
        ? StdOut
        : $"{StdOut}\n--- STDERR ---\n{StdErr}";
}
