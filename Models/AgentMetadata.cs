using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Self-description of an Agent. Used by AgentManager to route prompts
/// to the right agent based on domain and capability.
/// </summary>
public sealed record AgentMetadata(
    string AgentId,
    string Name,
    string Description,
    string Domain,
    IReadOnlyList<string> SupportedTaskIds,
    IReadOnlyList<string> RequiredInputs,
    IReadOnlyList<string> ProvidedOutputs,
    ImpactLevel MaxImpact,
    string Version = "1.0");
