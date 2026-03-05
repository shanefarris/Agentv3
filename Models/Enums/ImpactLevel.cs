namespace RTFMv2.Agents.Models.Enums;

/// <summary>
/// Impact classification for a tool, task, or agent.
/// Used to enforce safety controls and require appropriate approvals.
/// </summary>
public enum ImpactLevel
{
    /// <summary>No active interaction with the target; read-only observation only.</summary>
    Passive,

    /// <summary>Sends requests to the target but low risk of disruption or detection.</summary>
    ActiveLow,

    /// <summary>Actively interacts with the target with moderate disruption risk.</summary>
    ActiveHigh,

    /// <summary>May cause service disruption, account lockout, or other disruptive effects.</summary>
    PotentiallyDisruptive
}
