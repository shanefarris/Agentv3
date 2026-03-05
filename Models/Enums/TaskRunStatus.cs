namespace RTFMv2.Agents.Models.Enums;

/// <summary>Outcome status for a task execution.</summary>
public enum TaskRunStatus
{
    /// <summary>Task fully achieved its defined objective.</summary>
    Succeeded,

    /// <summary>Task completed but did not achieve its objective.</summary>
    Failed,

    /// <summary>Task was blocked by WAF, captcha, permissions, or account lockout risk.</summary>
    Blocked,

    /// <summary>Task was stopped due to policy, risk threshold, or scope restriction.</summary>
    Abandoned,

    /// <summary>Task exceeded its allowed execution time.</summary>
    Timeout,

    /// <summary>Task partially achieved its objective; included only when partial completion is meaningful.</summary>
    Partial
}
