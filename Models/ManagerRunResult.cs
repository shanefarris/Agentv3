using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// The final consolidated result returned by the AgentManager to the caller.
/// Includes human-readable summary, all agent results, collected evidence,
/// and the path to the audit log file.
/// </summary>
public sealed record ManagerRunResult(
    string Prompt,
    AgentRunStatus Status,
    IReadOnlyList<AgentRunResult> AgentResults,
    IReadOnlyList<string> ConsolidatedFindings,
    IReadOnlyList<EvidenceArtifact> AllEvidence,
    string HighLevelSummary,
    string AuditLogPath,
    int OverallConfidenceScore,
    CorrelationIds CorrelationIds,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt)
{
    public bool IsSuccess => Status == AgentRunStatus.Succeeded;
}
