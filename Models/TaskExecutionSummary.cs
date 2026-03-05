using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Human-readable and machine-readable summary of a completed task execution.
/// Generated at the end of every task, regardless of outcome.
/// </summary>
public sealed record TaskExecutionSummary(
    TaskRunStatus FinalStatus,
    string WhatAttempted,
    IReadOnlyList<string> KeyFindings,
    string WhySucceededOrFailed,
    IReadOnlyList<string> RecommendedNextTasks,
    IReadOnlyList<ContextPatch> ContextPatchProposals);
