using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Structured summary of a completed agent execution.
/// Machine-readable and persistable; AI-assisted or template-generated.
/// </summary>
public sealed record AgentExecutionSummary(
    string OriginalObjective,
    IReadOnlyList<string> TasksExecuted,
    IReadOnlyList<string> KeyFindings,
    IReadOnlyList<EvidenceArtifact> EvidenceRefs,
    AgentRunStatus FinalStatus,
    string FinalDecision,
    int ConfidenceLevel,
    IReadOnlyList<string> SuggestedNextActions);
