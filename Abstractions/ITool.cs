using RTFMv2.Agents.Models;

namespace RTFMv2.Agents.Abstractions;

/// <summary>
/// The lowest-level execution component. A Tool is responsible for executing a specific
/// capability (CLI command, browser automation, API call). It does not decide why it runs —
/// that is the Task's responsibility. It focuses on how to run reliably, capture evidence,
/// and expose results in a structured way.
/// </summary>
public interface ITool
{
    /// <summary>Stable, unique identifier for this tool.</summary>
    ToolMetadata Metadata { get; }

    /// <summary>
    /// Validates that all prerequisites for this tool are met (binary presence, permissions, etc.)
    /// before execution is attempted. Returns false with a descriptive reason if not ready.
    /// </summary>
    bool ValidatePrerequisites(out string reason);

    /// <summary>
    /// Renders the execution plan (command, parameters) without actually running anything.
    /// Used for auditing and dry-run testing.
    /// </summary>
    Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default);

    /// <summary>
    /// Executes the tool against the provided request. Returns a structured result even on failure.
    /// Tools must never throw and lose context — all failures must be captured in ToolRunResult.
    /// </summary>
    Task<ToolRunResult> ExecuteAsync(
        ToolRunRequest request,
        AgentContext context,
        CancellationToken cancellationToken = default);
}
