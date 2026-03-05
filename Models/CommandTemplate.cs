namespace RTFMv2.Agents.Models;

/// <summary>
/// Represents a predefined execution template for a tool.
/// Tools can define multiple templates (e.g., baseline, tamper, aggressive)
/// and attempt them in order when earlier variants fail.
/// </summary>
public sealed record CommandTemplate(
    string TemplateId,
    string Name,
    string Description,
    string CommandPattern,
    IReadOnlyDictionary<string, string> DefaultParameters,
    string? Precondition = null);
