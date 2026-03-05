using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Self-description of a Task. Defines what the task aims to achieve,
/// what it needs, how it determines success, and which tools it may use.
/// </summary>
public sealed record TaskMetadata(
    string TaskId,
    string Name,
    string Category,
    string Description,
    IReadOnlyList<string> RequiredContextKeys,
    IReadOnlyList<string> SuccessCriteria,
    IReadOnlyList<string> FailureCriteria,
    IReadOnlyList<string> AllowedToolIds,
    ImpactLevel Impact,
    int MaxToolRetries = 3,
    TimeSpan? MaxDuration = null);
