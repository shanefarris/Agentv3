using RTFMv2.Agents.Abstractions;

namespace RTFMv2.Agents.Registry;

/// <summary>
/// Registry of all available Tools. Tools are registered at startup and can be
/// enabled or disabled centrally. Adding a new Tool does not require modifying
/// existing tools (open/closed principle).
/// </summary>
public sealed class ToolRegistry
{
    private readonly Dictionary<string, ITool> _tools = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _disabled = new(StringComparer.OrdinalIgnoreCase);

    public ToolRegistry(IEnumerable<ITool> tools)
    {
        foreach (var tool in tools)
        {
            _tools[tool.Metadata.ToolId] = tool;
        }
    }

    /// <summary>Returns all registered and enabled tools.</summary>
    public IReadOnlyList<ITool> GetEnabled() =>
        _tools.Values
              .Where(t => !_disabled.Contains(t.Metadata.ToolId))
              .ToList();

    /// <summary>Returns a specific tool by ID, or null if not registered.</summary>
    public ITool? Get(string toolId) =>
        _tools.TryGetValue(toolId, out var tool) ? tool : null;

    /// <summary>Returns whether a given tool ID is registered and enabled.</summary>
    public bool IsAvailable(string toolId) =>
        _tools.ContainsKey(toolId) && !_disabled.Contains(toolId);

    /// <summary>Disables a tool centrally (it remains registered but will not be offered).</summary>
    public void Disable(string toolId) => _disabled.Add(toolId);

    /// <summary>Re-enables a previously disabled tool.</summary>
    public void Enable(string toolId) => _disabled.Remove(toolId);

    /// <summary>Returns metadata for all registered tools (enabled and disabled).</summary>
    public IReadOnlyList<string> GetSummary() =>
        _tools.Values
              .Select(t => $"{t.Metadata.ToolId} v{t.Metadata.Version} [{(IsAvailable(t.Metadata.ToolId) ? "enabled" : "disabled")}]")
              .ToList();
}
