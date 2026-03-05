namespace RTFMv2.Agents.Models.Enums;

/// <summary>Outcome status for a single tool execution.</summary>
public enum ToolRunStatus
{
    /// <summary>Tool completed and produced the expected output.</summary>
    Success,

    /// <summary>Tool ran but failed to produce meaningful output.</summary>
    Failed,

    /// <summary>Tool produced some output but not a full result (e.g., partial scan).</summary>
    Partial,

    /// <summary>Tool is not applicable to the current context (missing prerequisites, wrong scope).</summary>
    NotApplicable,

    /// <summary>Tool was blocked (WAF, captcha, account lockout risk, out-of-scope).</summary>
    Blocked,

    /// <summary>Tool exceeded its allowed execution time.</summary>
    Timeout
}
