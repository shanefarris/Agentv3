using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Structured result returned by every task execution.
/// Tasks must always return this — never throw and lose context.
/// </summary>
public sealed record TaskRunResult(
    string TaskId,
    TaskRunStatus Status,
    TaskEvidenceRecord EvidenceRecord,
    TaskExecutionSummary Summary,
    IReadOnlyList<ContextPatch> ContextPatches,
    CorrelationIds CorrelationIds,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt)
{
    public bool IsSuccess => Status == TaskRunStatus.Succeeded;

    public static TaskRunResult Failure(
        string taskId,
        TaskRunStatus status,
        string reason,
        CorrelationIds correlationIds,
        DateTimeOffset startedAt) =>
        new(
            taskId,
            status,
            new TaskEvidenceRecord(),
            new TaskExecutionSummary(status, reason, [], reason, [], []),
            [],
            correlationIds,
            startedAt,
            DateTimeOffset.UtcNow);
}
