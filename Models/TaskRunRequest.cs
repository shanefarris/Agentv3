namespace RTFMv2.Agents.Models;

/// <summary>All inputs required to execute a task.</summary>
public sealed record TaskRunRequest(
    string TaskId,
    IReadOnlyDictionary<string, string> Inputs,
    SafetyPolicy SafetyPolicy,
    CorrelationIds CorrelationIds,
    string WorkingDirectory);
