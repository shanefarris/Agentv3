namespace RTFMv2.Agents.Models.Enums;

/// <summary>Outcome status for an agent execution.</summary>
public enum AgentRunStatus
{
    /// <summary>Agent fully satisfied the original objective.</summary>
    Succeeded,

    /// <summary>Agent completed but could not satisfy the objective.</summary>
    Failed,

    /// <summary>Agent was blocked and could not proceed.</summary>
    Blocked,

    /// <summary>Agent partially satisfied the objective.</summary>
    Partial,

    /// <summary>Agent was aborted due to policy, safety violation, or scope issue.</summary>
    Aborted,

    /// <summary>Agent exceeded its allowed execution time budget.</summary>
    Timeout
}
