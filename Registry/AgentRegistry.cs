using RTFMv2.Agents.Abstractions;

namespace RTFMv2.Agents.Registry;

/// <summary>
/// Registry of all available Agents. The AgentManager reads metadata
/// from this registry to route incoming prompts to the correct agent.
/// </summary>
public sealed class AgentRegistry
{
    private readonly Dictionary<string, IAgent> _agents = new(StringComparer.OrdinalIgnoreCase);

    public AgentRegistry(IEnumerable<IAgent> agents)
    {
        foreach (var agent in agents)
        {
            _agents[agent.Metadata.AgentId] = agent;
        }
    }

    /// <summary>Returns all registered agents.</summary>
    public IReadOnlyList<IAgent> GetAll() => _agents.Values.ToList();

    /// <summary>Returns an agent by its ID, or null if not registered.</summary>
    public IAgent? Get(string agentId) =>
        _agents.TryGetValue(agentId, out var agent) ? agent : null;

    /// <summary>
    /// Returns a summary of all agents and their domains for use in AI routing prompts.
    /// </summary>
    public string BuildCapabilitySummary() =>
        string.Join(", ", _agents.Values.Select(a =>
            $"{a.Metadata.AgentId}(domain={a.Metadata.Domain}; tasks=[{string.Join(",", a.Metadata.SupportedTaskIds)}])"));
}
