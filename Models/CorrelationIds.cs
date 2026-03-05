namespace RTFMv2.Agents.Models;

/// <summary>
/// Immutable set of correlation identifiers that flows through every layer of the framework.
/// Every log entry, tool result, task result, and agent result carries these IDs
/// to enable full traceability of a request end-to-end.
/// </summary>
public sealed record CorrelationIds(
    string RequestId,
    string AgentRunId,
    string TaskRunId,
    string ToolRunId)
{
    /// <summary>Creates a new root set for a fresh AgentManager request.</summary>
    public static CorrelationIds NewRequest() =>
        new(
            Guid.NewGuid().ToString("N"),
            string.Empty,
            string.Empty,
            string.Empty);

    /// <summary>Creates a new AgentRun scope under the current RequestId.</summary>
    public CorrelationIds WithNewAgentRun() =>
        this with { AgentRunId = Guid.NewGuid().ToString("N"), TaskRunId = string.Empty, ToolRunId = string.Empty };

    /// <summary>Creates a new TaskRun scope under the current AgentRunId.</summary>
    public CorrelationIds WithNewTaskRun() =>
        this with { TaskRunId = Guid.NewGuid().ToString("N"), ToolRunId = string.Empty };

    /// <summary>Creates a new ToolRun scope under the current TaskRunId.</summary>
    public CorrelationIds WithNewToolRun() =>
        this with { ToolRunId = Guid.NewGuid().ToString("N") };

    public override string ToString() =>
        $"{RequestId}/{AgentRunId}/{TaskRunId}/{ToolRunId}";
}
