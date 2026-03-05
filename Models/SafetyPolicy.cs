namespace RTFMv2.Agents.Models;

/// <summary>
/// Safety constraints that flow from AgentManager → Agent → Task → Tool.
/// Each layer must enforce these locally — they must not rely on higher layers
/// to remember the policy.
/// </summary>
public sealed record SafetyPolicy(
    IReadOnlyList<string> AllowedScope,
    IReadOnlyList<string> DenyList,
    int MaxRequestsPerMinute,
    bool NoBruteForce,
    bool NoDestructiveActions,
    int MaxRetries,
    TimeSpan MaxTotalDuration)
{
    /// <summary>A permissive default policy for development and testing.</summary>
    public static SafetyPolicy Default => new(
        AllowedScope: [],
        DenyList: [],
        MaxRequestsPerMinute: 60,
        NoBruteForce: true,
        NoDestructiveActions: true,
        MaxRetries: 3,
        MaxTotalDuration: TimeSpan.FromMinutes(10));

    /// <summary>Checks whether a given URL/host is within the allowed scope.</summary>
    public bool IsInScope(string target)
    {
        if (AllowedScope.Count == 0)
        {
            return true;
        }

        return AllowedScope.Any(scope =>
            target.StartsWith(scope, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Checks whether a given URL/host is explicitly denied.</summary>
    public bool IsDenied(string target)
    {
        return DenyList.Any(denied =>
            target.StartsWith(denied, StringComparison.OrdinalIgnoreCase));
    }
}
