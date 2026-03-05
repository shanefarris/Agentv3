using RTFMv2.Agents.Models;
using RTFMv2.Core;

namespace RTFMv2.Agents.Infrastructure;

/// <summary>
/// Dual-sink logger for the RTFMv2.Agents framework.
/// Every entry is written to:
///   1. RTFMv2.Core's ILogManager (existing console/UI output pipeline).
///   2. A timestamped text audit log file on disk (append-only, immutable after write).
///
/// Every log entry includes correlation IDs and a timestamp to enable full traceability.
/// </summary>
public sealed class AuditLogger
{
    private readonly ILogManager _logManager;
    private readonly string _logFilePath;
    private readonly object _lock = new();

    public AuditLogger(ILogManager logManager, string logDirectory)
    {
        _logManager = logManager;
        Directory.CreateDirectory(logDirectory);
        var timestamp = DateTime.UtcNow.ToString("yyyy-MM-dd-HH-mm-ss");
        var runId = Guid.NewGuid().ToString("N")[..8];
        var fileName = $"agents-audit-{timestamp}-{runId}.log";
        _logFilePath = Path.Combine(logDirectory, fileName);
    }

    /// <summary>Path to the current audit log file.</summary>
    public string LogFilePath => _logFilePath;

    public void Info(string message, CorrelationIds? ids = null)
    {
        var formatted = Format("INFO", message, ids);
        _logManager.Info(formatted);
        Append(formatted);
    }

    public void Warning(string message, CorrelationIds? ids = null)
    {
        var formatted = Format("WARN", message, ids);
        _logManager.Warning(formatted);
        Append(formatted);
    }

    public void Error(string message, CorrelationIds? ids = null, Exception? ex = null)
    {
        var formatted = Format("ERROR", message, ids);
        if (ex is not null)
        {
            formatted += $"\n  Exception: {ex.GetType().Name}: {ex.Message}";
        }
        _logManager.Error(formatted);
        Append(formatted);
    }

    public void ToolExecuted(
        string toolId,
        string command,
        bool success,
        string? rawOutput,
        IReadOnlyList<EvidenceArtifact>? evidence,
        CorrelationIds ids)
    {
        var outcome = success ? "SUCCESS" : "FAILURE";
        Info($"[TOOL][{outcome}] {toolId} | cmd: {command}", ids);

        if (!string.IsNullOrWhiteSpace(rawOutput))
        {
            Info($"[TOOL][OUTPUT] {toolId}{Environment.NewLine}{rawOutput}", ids);
        }

        if (evidence is null || evidence.Count == 0)
            return;

        foreach (var artifact in evidence.Where(a =>
                     a.Type == ArtifactType.Command &&
                     (!string.IsNullOrWhiteSpace(a.InlineData) || !string.IsNullOrWhiteSpace(a.FilePath))))
        {
            var payload = !string.IsNullOrWhiteSpace(artifact.InlineData)
                ? artifact.InlineData!
                : $"file: {artifact.FilePath}";

            Info($"[TOOL][COMMAND-OUTPUT] {toolId} | {artifact.Description}{Environment.NewLine}{payload}", ids);
        }
    }

    public void TaskStarted(string taskId, CorrelationIds ids) =>
        Info($"[TASK][START] {taskId}", ids);

    public void TaskCompleted(string taskId, bool success, string status, CorrelationIds ids) =>
        Info($"[TASK][{(success ? "SUCCESS" : "FAILURE")}] {taskId} | status: {status}", ids);

    public void AgentStarted(string agentId, CorrelationIds ids) =>
        Info($"[AGENT][START] {agentId}", ids);

    public void AgentCompleted(string agentId, bool success, string status, CorrelationIds ids) =>
        Info($"[AGENT][{(success ? "SUCCESS" : "FAILURE")}] {agentId} | status: {status}", ids);

    public void RoutingDecision(string decision, CorrelationIds ids) =>
        Info($"[ROUTING] {decision}", ids);

    public void AiDecision(string decision, CorrelationIds ids) =>
        Info($"[AI] {decision}", ids);

    private static string Format(string level, string message, CorrelationIds? ids)
    {
        var ts = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff");
        var correlations = ids?.ToString() ?? "---";
        return $"[{ts}] [{level}] [{correlations}] {message}";
    }

    private void Append(string line)
    {
        lock (_lock)
        {
            try
            {
                File.AppendAllText(_logFilePath, line + Environment.NewLine);
            }
            catch
            {
                // Log file write must never crash the framework
            }
        }
    }
}
