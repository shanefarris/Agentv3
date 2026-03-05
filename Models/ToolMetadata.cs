using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Self-description of a Tool. Consumed by the ToolRegistry for discovery,
/// the AgentManager for metadata-driven routing, and the UI for display.
/// </summary>
public sealed record ToolMetadata(
    string ToolId,
    string Name,
    string Category,
    string Description,
    IReadOnlyList<string> SupportedPlatforms,
    ImpactLevel Impact,
    IReadOnlyDictionary<string, ParameterSchema> InputsSchema,
    IReadOnlyDictionary<string, string> OutputsSchema,
    IReadOnlyList<CommandTemplate> CommandTemplates,
    string Version = "1.0");

/// <summary>Schema definition for a single input parameter.</summary>
public sealed record ParameterSchema(
    string Type,
    string Description,
    bool Required,
    string? DefaultValue = null,
    IReadOnlyList<string>? AllowedValues = null);
