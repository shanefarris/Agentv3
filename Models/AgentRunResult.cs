using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Structured result returned by every agent execution.
/// Agents must always return this — never throw and lose context.
/// </summary>
public sealed record AgentRunResult(
    string AgentId,
    AgentRunStatus Status,
    IReadOnlyList<TaskRunResult> TaskHistory,
    IReadOnlyList<string> KeyFindings,
    IReadOnlyList<EvidenceArtifact> EvidenceRefs,
    AgentExecutionSummary Summary,
    IReadOnlyList<ContextPatch> ContextPatches,
    int ConfidenceScore,
    CorrelationIds CorrelationIds,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt)
{
    public bool IsSuccess => Status == AgentRunStatus.Succeeded;

    public static AgentRunResult Failure(
        string agentId,
        AgentRunStatus status,
        string reason,
        CorrelationIds correlationIds,
        DateTimeOffset startedAt) =>
        new(
            agentId,
            status,
            [],
            [],
            [],
            new AgentExecutionSummary(reason, [], [], [], status, reason, 0, []),
            [],
            0,
            correlationIds,
            startedAt,
            DateTimeOffset.UtcNow);
}
