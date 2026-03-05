namespace RTFMv2.Agents.Models;

/// <summary>All inputs required to invoke a single tool execution.</summary>
public sealed record ToolRunRequest(
    string ToolId,
    IReadOnlyDictionary<string, string> Inputs,
    SafetyPolicy SafetyPolicy,
    CorrelationIds CorrelationIds,
    string WorkingDirectory,
    string? PreferredTemplateId = null);
