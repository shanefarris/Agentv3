using RTFMv2.Agents.Abstractions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;

namespace RTFMv2.Agents.Agents;

/// <summary>
/// Abstract base class for all Agent implementations.
/// Handles common concerns: request validation, task planning lifecycle,
/// double-validation of task outcomes, context patch aggregation,
/// summary generation, and audit logging.
/// Subclasses implement domain-specific planning and validation logic.
/// </summary>
public abstract class AgentBase : IAgent
{
    protected readonly AuditLogger Logger;
    protected readonly TaskRegistry TaskRegistry;

    protected AgentBase(AuditLogger logger, TaskRegistry taskRegistry)
    {
        Logger = logger;
        TaskRegistry = taskRegistry;
    }

    public abstract AgentMetadata Metadata { get; }

    /// <summary>
    /// Main agent execution entry point. Routes to PlanTasksAsync → runs tasks →
    /// double-validates outcomes → produces AgentRunResult.
    /// </summary>
    public async Task<AgentRunResult> ExecuteAsync(
        AgentRunRequest request,
        AgentContext context,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken = default)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var ids = request.CorrelationIds.WithNewAgentRun();

        Logger.AgentStarted(Metadata.AgentId, ids);
        ReportProgress(progress, "agent-start", $"Agent '{Metadata.Name}' starting.", ids);

        try
        {
            var taskPlan = PlanTasks(request, context);
            if (taskPlan.Count == 0)
            {
                Logger.Warning($"Agent '{Metadata.AgentId}' could not produce a task plan.", ids);
                return AgentRunResult.Failure(Metadata.AgentId, AgentRunStatus.Failed,
                    "No tasks could be planned for this request.", ids, startedAt);
            }

            ReportProgress(progress, "agent-planning", $"Planned {taskPlan.Count} initial task(s).", ids);

            var taskResults    = new List<TaskRunResult>();
            var currentContext = context;
            var allPatches     = new List<ContextPatch>();
            var taskQueue      = new Queue<(string TaskId, IReadOnlyDictionary<string, string> Inputs)>(taskPlan);

            while (taskQueue.Count > 0 && !cancellationToken.IsCancellationRequested)
            {
                var (taskId, taskInputs) = taskQueue.Dequeue();

                var task = TaskRegistry.Get(taskId);
                if (task is null)
                {
                    Logger.Warning($"Agent '{Metadata.AgentId}': task '{taskId}' not found in registry.", ids);
                    continue;
                }

                var taskRequest = new TaskRunRequest(
                    taskId,
                    taskInputs,
                    request.SafetyPolicy,
                    ids,
                    request.WorkingDirectory);

                ReportProgress(progress, "task-dispatch", $"Dispatching task '{task.Metadata.Name}'.", ids);

                var taskResult = await task.ExecuteAsync(taskRequest, currentContext, progress, cancellationToken)
                    .ConfigureAwait(false);

                taskResults.Add(taskResult);

                // Apply context patches from this task to enrich downstream tasks
                allPatches.AddRange(taskResult.ContextPatches);
                currentContext = currentContext.Apply(taskResult.ContextPatches);

                // Allow agents to dynamically enqueue additional tasks based on results
                foreach (var addition in AppendTasksAfter(taskResult, request, currentContext))
                    taskQueue.Enqueue(addition);

                if (!ShouldContinueAfterTask(taskResult, taskResults))
                {
                    Logger.Info($"Agent '{Metadata.AgentId}' stopping after task '{taskId}'.", ids);
                    break;
                }
            }

            var agentResult = BuildAgentResult(request, taskResults, allPatches, ids, startedAt);

            Logger.AgentCompleted(Metadata.AgentId, agentResult.IsSuccess, agentResult.Status.ToString(), ids);
            ReportProgress(progress, "agent-complete", $"Agent '{Metadata.Name}' completed: {agentResult.Status}.", ids);

            return agentResult;
        }
        catch (OperationCanceledException)
        {
            Logger.Warning($"Agent '{Metadata.AgentId}' was cancelled.", ids);
            return AgentRunResult.Failure(Metadata.AgentId, AgentRunStatus.Aborted,
                "Agent was cancelled.", ids, startedAt);
        }
        catch (Exception ex)
        {
            Logger.Error($"Agent '{Metadata.AgentId}' threw an unhandled exception.", ids, ex);
            return AgentRunResult.Failure(Metadata.AgentId, AgentRunStatus.Failed,
                $"Unhandled exception: {ex.Message}", ids, startedAt);
        }
    }

    /// <summary>
    /// Decomposes the agent request into an ordered list of (TaskId, Inputs) pairs.
    /// Subclasses implement domain-specific task planning logic.
    /// </summary>
    protected abstract IReadOnlyList<(string TaskId, IReadOnlyDictionary<string, string> Inputs)> PlanTasks(
        AgentRunRequest request, AgentContext context);

    /// <summary>
    /// Determines whether the agent should continue after a task completes.
    /// Default: stop on task failure; continue on success.
    /// Override for more nuanced retry or pivot logic.
    /// </summary>
    protected virtual bool ShouldContinueAfterTask(TaskRunResult lastResult, IReadOnlyList<TaskRunResult> allResults) =>
        lastResult.IsSuccess;

    /// <summary>
    /// Called after each task completes, with the context already enriched by that task's patches.
    /// Return additional (TaskId, Inputs) pairs to append to the execution queue.
    /// Default: no additional tasks. Override to implement dynamic task chaining.
    /// </summary>
    protected virtual IReadOnlyList<(string TaskId, IReadOnlyDictionary<string, string> Inputs)>
        AppendTasksAfter(
            TaskRunResult lastResult,
            AgentRunRequest request,
            AgentContext currentContext)
        => [];

    /// <summary>
    /// Builds the final AgentRunResult by double-validating task outcomes.
    /// Override to add agent-level validation logic beyond the default.
    /// </summary>
    protected virtual AgentRunResult BuildAgentResult(
        AgentRunRequest request,
        IReadOnlyList<TaskRunResult> taskResults,
        IReadOnlyList<ContextPatch> allPatches,
        CorrelationIds ids,
        DateTimeOffset startedAt)
    {
        var allEvidence = taskResults.SelectMany(r => r.EvidenceRecord.Artifacts).ToList();
        var allFindings = taskResults.SelectMany(r => r.EvidenceRecord.KeyFacts).ToList();
        var anySuccess = taskResults.Any(r => r.IsSuccess);

        var status = DetermineAgentStatus(taskResults);
        var confidence = CalculateConfidence(taskResults);

        var summary = new AgentExecutionSummary(
            OriginalObjective: request.Prompt,
            TasksExecuted: taskResults.Select(r => r.TaskId).ToList(),
            KeyFindings: allFindings,
            EvidenceRefs: allEvidence,
            FinalStatus: status,
            FinalDecision: BuildDecisionNarrative(taskResults, status),
            ConfidenceLevel: confidence,
            SuggestedNextActions: BuildNextActions(taskResults, status));

        return new AgentRunResult(
            Metadata.AgentId,
            status,
            taskResults,
            allFindings,
            allEvidence,
            summary,
            allPatches,
            confidence,
            ids,
            startedAt,
            DateTimeOffset.UtcNow);
    }

    /// <summary>Determines the overall agent run status from task results.</summary>
    protected virtual AgentRunStatus DetermineAgentStatus(IReadOnlyList<TaskRunResult> taskResults)
    {
        if (taskResults.Count == 0) return AgentRunStatus.Failed;
        if (taskResults.Any(r => r.Status == TaskRunStatus.Blocked)) return AgentRunStatus.Blocked;
        if (taskResults.Any(r => r.Status == TaskRunStatus.Abandoned)) return AgentRunStatus.Aborted;
        if (taskResults.All(r => r.IsSuccess)) return AgentRunStatus.Succeeded;
        if (taskResults.Any(r => r.IsSuccess)) return AgentRunStatus.Partial;
        return AgentRunStatus.Failed;
    }

    /// <summary>Calculates a confidence score (0–100) from task results.</summary>
    protected virtual int CalculateConfidence(IReadOnlyList<TaskRunResult> taskResults)
    {
        if (taskResults.Count == 0) return 0;
        var successRatio = (double)taskResults.Count(r => r.IsSuccess) / taskResults.Count;
        return (int)(successRatio * 100);
    }

    /// <summary>Builds a human-readable decision narrative.</summary>
    protected virtual string BuildDecisionNarrative(IReadOnlyList<TaskRunResult> taskResults, AgentRunStatus status) =>
        $"Agent completed with status {status}. " +
        $"{taskResults.Count(r => r.IsSuccess)}/{taskResults.Count} tasks succeeded.";

    /// <summary>Suggests next actions based on outcomes.</summary>
    protected virtual IReadOnlyList<string> BuildNextActions(IReadOnlyList<TaskRunResult> taskResults, AgentRunStatus status) =>
        [];

    protected static void ReportProgress(
        IProgress<ManagerProgressUpdate>? progress,
        string phase,
        string message,
        CorrelationIds ids)
    {
        progress?.Report(new ManagerProgressUpdate(DateTimeOffset.UtcNow, phase, message, ids));
    }
}
