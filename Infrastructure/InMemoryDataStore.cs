using System.Collections.Concurrent;
using RTFMv2.Agents.Models;

namespace RTFMv2.Agents.Infrastructure;

/// <summary>
/// Thread-safe, in-memory store for all intelligence collected during a single
/// AgentManager.HandlePromptAsync() call.
///
/// Stores: cookies, headers, tokens, URLs, parameters, findings, tool logs,
/// task summaries, and agent summaries. Queryable by ToolId, TaskId, or AgentId.
///
/// This is scoped to a single run. Future versions will persist to
/// ILocalDatabaseManager from RTFMv2.Core.
/// </summary>
public sealed class InMemoryDataStore
{
    private readonly ConcurrentBag<CapturedCookie> _cookies = [];
    private readonly ConcurrentBag<CapturedHeader> _headers = [];
    private readonly ConcurrentBag<CapturedUrl> _urls = [];
    private readonly ConcurrentBag<CapturedFinding> _findings = [];
    private readonly ConcurrentBag<ToolLogEntry> _toolLogs = [];
    private readonly ConcurrentBag<TaskSummaryEntry> _taskSummaries = [];
    private readonly ConcurrentBag<AgentSummaryEntry> _agentSummaries = [];
    private readonly ConcurrentBag<EvidenceArtifact> _artifacts = [];

    // --- Storage methods ---

    public void StoreCookie(string taskId, string toolId, string name, string value, bool isAuth, string source) =>
        _cookies.Add(new CapturedCookie(taskId, toolId, name, value, isAuth, source, DateTimeOffset.UtcNow));

    public void StoreHeader(string taskId, string toolId, string url, string phase, string rawHeaders) =>
        _headers.Add(new CapturedHeader(taskId, toolId, url, phase, rawHeaders, DateTimeOffset.UtcNow));

    public void StoreUrl(string taskId, string toolId, string url, string context) =>
        _urls.Add(new CapturedUrl(taskId, toolId, url, context, DateTimeOffset.UtcNow));

    public void StoreFinding(string taskId, string agentId, string findingType, string description, string? evidence = null) =>
        _findings.Add(new CapturedFinding(taskId, agentId, findingType, description, evidence, DateTimeOffset.UtcNow));

    public void StoreToolLog(string toolId, string taskId, string command, string output, bool success, CorrelationIds ids) =>
        _toolLogs.Add(new ToolLogEntry(toolId, taskId, command, output, success, ids, DateTimeOffset.UtcNow));

    public void StoreTaskSummary(string taskId, string agentId, string status, string summary, CorrelationIds ids) =>
        _taskSummaries.Add(new TaskSummaryEntry(taskId, agentId, status, summary, ids, DateTimeOffset.UtcNow));

    public void StoreAgentSummary(string agentId, string status, string summary, CorrelationIds ids) =>
        _agentSummaries.Add(new AgentSummaryEntry(agentId, status, summary, ids, DateTimeOffset.UtcNow));

    public void StoreArtifact(EvidenceArtifact artifact) => _artifacts.Add(artifact);

    // --- Query methods ---

    public IReadOnlyList<CapturedCookie> GetCookies(string? taskId = null) =>
        Filter(_cookies, c => taskId is null || c.TaskId == taskId);

    public IReadOnlyList<CapturedCookie> GetAuthCookies() =>
        Filter(_cookies, c => c.IsAuth);

    public IReadOnlyList<CapturedHeader> GetHeaders(string? taskId = null) =>
        Filter(_headers, h => taskId is null || h.TaskId == taskId);

    public IReadOnlyList<CapturedFinding> GetFindings(string? agentId = null) =>
        Filter(_findings, f => agentId is null || f.AgentId == agentId);

    public IReadOnlyList<ToolLogEntry> GetToolLogs(string? toolId = null) =>
        Filter(_toolLogs, l => toolId is null || l.ToolId == toolId);

    public IReadOnlyList<EvidenceArtifact> GetArtifacts() => _artifacts.ToList();

    public IReadOnlyList<string> GetConsolidatedFindings() =>
        _findings.Select(f => $"[{f.FindingType}] {f.Description}").ToList();

    private static IReadOnlyList<T> Filter<T>(ConcurrentBag<T> bag, Func<T, bool> predicate) =>
        bag.Where(predicate).ToList();
}

// --- Data Records ---

public sealed record CapturedCookie(string TaskId, string ToolId, string Name, string Value, bool IsAuth, string Source, DateTimeOffset CapturedAt);
public sealed record CapturedHeader(string TaskId, string ToolId, string Url, string Phase, string RawHeaders, DateTimeOffset CapturedAt);
public sealed record CapturedUrl(string TaskId, string ToolId, string Url, string Context, DateTimeOffset CapturedAt);
public sealed record CapturedFinding(string TaskId, string AgentId, string FindingType, string Description, string? Evidence, DateTimeOffset CapturedAt);
public sealed record ToolLogEntry(string ToolId, string TaskId, string Command, string Output, bool Success, CorrelationIds CorrelationIds, DateTimeOffset ExecutedAt);
public sealed record TaskSummaryEntry(string TaskId, string AgentId, string Status, string Summary, CorrelationIds CorrelationIds, DateTimeOffset CompletedAt);
public sealed record AgentSummaryEntry(string AgentId, string Status, string Summary, CorrelationIds CorrelationIds, DateTimeOffset CompletedAt);
