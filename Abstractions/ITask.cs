using RTFMv2.Agents.Models;

namespace RTFMv2.Agents.Abstractions;

/// <summary>
/// A Task represents a single, well-defined objective. It orchestrates one or more Tools
/// to achieve its goal. The Task is responsible for deciding when it is done — either
/// by succeeding or by determining the objective is infeasible under current constraints.
/// </summary>
public interface ITask
{
    /// <summary>Self-description of this task including success/failure criteria and allowed tools.</summary>
    TaskMetadata Metadata { get; }

    /// <summary>
    /// Executes the task, orchestrating tools as needed. Reports progress throughout.
    /// Must return a structured result even on failure — never throw and lose context.
    /// </summary>
    Task<TaskRunResult> ExecuteAsync(
        TaskRunRequest request,
        AgentContext context,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken = default);
}
