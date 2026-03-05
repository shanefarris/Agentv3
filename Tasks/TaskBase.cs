using RTFMv2.Agents.Abstractions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;

namespace RTFMv2.Agents.Tasks;

/// <summary>
/// Abstract base class for all Task implementations.
/// Handles common concerns: precondition validation, tool allowlist enforcement,
/// evidence record maintenance, AI-driven decision hooks, and producing
/// a TaskExecutionSummary. Subclasses implement the actual orchestration logic.
/// </summary>
public abstract class TaskBase : ITask
{
    protected readonly AuditLogger Logger;
    protected readonly ToolRegistry ToolRegistry;

    protected TaskBase(AuditLogger logger, ToolRegistry toolRegistry)
    {
        Logger = logger;
        ToolRegistry = toolRegistry;
    }

    public abstract TaskMetadata Metadata { get; }

    /// <summary>
    /// Main task execution entry point. Validates preconditions, delegates to
    /// <see cref="ExecuteCoreAsync"/>, and ensures a structured result is always returned.
    /// </summary>
    public async Task<TaskRunResult> ExecuteAsync(
        TaskRunRequest request,
        AgentContext context,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken = default)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var ids = request.CorrelationIds.WithNewTaskRun();

        Logger.TaskStarted(Metadata.TaskId, ids);
        ReportProgress(progress, "task-start", $"Task '{Metadata.Name}' starting.", ids);

        if (!ValidatePreconditions(request, context, out var preconditionError))
        {
            Logger.Warning($"Task '{Metadata.TaskId}' preconditions not met: {preconditionError}", ids);
            return TaskRunResult.Failure(Metadata.TaskId, TaskRunStatus.Failed, preconditionError, ids, startedAt);
        }

        if (!ValidateSafetyPolicy(request, out var policyViolation))
        {
            Logger.Warning($"Task '{Metadata.TaskId}' violates safety policy: {policyViolation}", ids);
            return TaskRunResult.Failure(Metadata.TaskId, TaskRunStatus.Abandoned, policyViolation, ids, startedAt);
        }

        try
        {
            var evidenceRecord = new TaskEvidenceRecord();
            var result = await ExecuteCoreAsync(request, context, evidenceRecord, ids, progress, cancellationToken)
                .ConfigureAwait(false);

            Logger.TaskCompleted(Metadata.TaskId, result.IsSuccess, result.Status.ToString(), ids);
            ReportProgress(progress, "task-complete",
                $"Task '{Metadata.Name}' completed: {result.Status}.", ids);

            return result;
        }
        catch (OperationCanceledException)
        {
            Logger.Warning($"Task '{Metadata.TaskId}' was cancelled.", ids);
            ReportProgress(progress, "task-cancelled", $"Task '{Metadata.Name}' was cancelled.", ids);
            return TaskRunResult.Failure(Metadata.TaskId, TaskRunStatus.Timeout,
                "Task was cancelled.", ids, startedAt);
        }
        catch (Exception ex)
        {
            Logger.Error($"Task '{Metadata.TaskId}' threw an unhandled exception.", ids, ex);
            return TaskRunResult.Failure(Metadata.TaskId, TaskRunStatus.Failed,
                $"Unhandled exception: {ex.Message}", ids, startedAt);
        }
    }

    /// <summary>Core orchestration logic implemented by subclasses.</summary>
    protected abstract Task<TaskRunResult> ExecuteCoreAsync(
        TaskRunRequest request,
        AgentContext context,
        TaskEvidenceRecord evidenceRecord,
        CorrelationIds ids,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken);

    /// <summary>
    /// Validates that required context keys are present. Override to add custom checks.
    /// </summary>
    protected virtual bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        foreach (var key in Metadata.RequiredContextKeys)
        {
            if (!request.Inputs.ContainsKey(key))
            {
                error = $"Required input '{key}' is missing.";
                return false;
            }
        }
        error = string.Empty;
        return true;
    }

    /// <summary>Validates the request does not violate the safety policy.</summary>
    protected virtual bool ValidateSafetyPolicy(TaskRunRequest request, out string violation)
    {
        violation = string.Empty;
        return true;
    }

    /// <summary>
    /// Retrieves an allowed tool by ID. Returns null and logs a warning if the tool
    /// is not in the allowlist or not registered.
    /// </summary>
    protected ITool? GetAllowedTool(string toolId, CorrelationIds ids)
    {
        if (!Metadata.AllowedToolIds.Contains(toolId, StringComparer.OrdinalIgnoreCase))
        {
            Logger.Warning($"Task '{Metadata.TaskId}' attempted to use disallowed tool '{toolId}'.", ids);
            return null;
        }

        var tool = ToolRegistry.Get(toolId);
        if (tool is null)
        {
            Logger.Warning($"Task '{Metadata.TaskId}': tool '{toolId}' is not registered.", ids);
        }
        return tool;
    }

    /// <summary>Reports a progress update if a receiver is configured.</summary>
    protected static void ReportProgress(
        IProgress<ManagerProgressUpdate>? progress,
        string phase,
        string message,
        CorrelationIds ids)
    {
        progress?.Report(new ManagerProgressUpdate(DateTimeOffset.UtcNow, phase, message, ids));
    }

    /// <summary>Helper to read an input value from the request.</summary>
    protected static bool TryGetInput(TaskRunRequest request, string key, out string value) =>
        request.Inputs.TryGetValue(key, out value!) && !string.IsNullOrWhiteSpace(value);

    /// <summary>Builds a TaskRunResult for a successful task completion.</summary>
    protected static TaskRunResult BuildSuccess(
        string taskId,
        TaskEvidenceRecord evidenceRecord,
        TaskExecutionSummary summary,
        IReadOnlyList<ContextPatch> contextPatches,
        CorrelationIds ids,
        DateTimeOffset startedAt) =>
        new(taskId, TaskRunStatus.Succeeded, evidenceRecord, summary, contextPatches, ids, startedAt, DateTimeOffset.UtcNow);

    /// <summary>Builds a TaskRunResult for a failed task.</summary>
    protected static TaskRunResult BuildFailure(
        string taskId,
        TaskRunStatus status,
        TaskEvidenceRecord evidenceRecord,
        TaskExecutionSummary summary,
        IReadOnlyList<ContextPatch> contextPatches,
        CorrelationIds ids,
        DateTimeOffset startedAt) =>
        new(taskId, status, evidenceRecord, summary, contextPatches, ids, startedAt, DateTimeOffset.UtcNow);
}
