namespace RTFMv2.Agents.Models;

/// <summary>Request passed to an Agent by the AgentManager.</summary>
public sealed record AgentRunRequest(
    string AgentId,
    string Prompt,
    IReadOnlyDictionary<string, string> Inputs,
    SafetyPolicy SafetyPolicy,
    CorrelationIds CorrelationIds,
    string WorkingDirectory);
