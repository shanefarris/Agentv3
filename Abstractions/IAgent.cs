using RTFMv2.Agents.Models;

namespace RTFMv2.Agents.Abstractions;

/// <summary>
/// An Agent represents a domain-focused execution unit (e.g., WebUIAgent, ApiAgent).
/// It receives a high-level request from the AgentManager, decomposes it into Tasks,
/// orchestrates task execution, double-validates outcomes, and produces a structured summary.
/// </summary>
public interface IAgent
{
    /// <summary>Self-description including domain, supported task types, and risk classification.</summary>
    AgentMetadata Metadata { get; }

    /// <summary>
    /// Executes the agent's domain logic against the provided request.
    /// Decomposes request → task plan → runs tasks → validates → produces AgentRunResult.
    /// Reports progress throughout via the provided IProgress.
    /// </summary>
    Task<AgentRunResult> ExecuteAsync(
        AgentRunRequest request,
        AgentContext context,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken = default);
}
