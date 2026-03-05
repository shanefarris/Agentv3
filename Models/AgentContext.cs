namespace RTFMv2.Agents.Models;

/// <summary>
/// A read-only snapshot of the shared intelligence context provided by the AgentManager.
/// Tools, Tasks, and Agents receive this but must never mutate it directly.
/// Instead they return <see cref="ContextPatch"/> proposals, which AgentManager applies.
/// </summary>
public sealed class AgentContext
{
    private readonly Dictionary<string, string> _store;

    public AgentContext(IEnumerable<KeyValuePair<string, string>>? initial = null)
    {
        _store = initial is null
            ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(initial, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Known target URLs, hosts, or ports.</summary>
    public IReadOnlyList<string> Targets => GetList("targets");

    /// <summary>Captured authentication cookies in "name=value" format.</summary>
    public IReadOnlyList<string> AuthCookies => GetList("auth_cookies");

    /// <summary>Captured HTTP headers.</summary>
    public IReadOnlyList<string> Headers => GetList("headers");

    /// <summary>Discovered endpoints/parameters from prior tool runs.</summary>
    public IReadOnlyList<string> DiscoveredEndpoints => GetList("discovered_endpoints");

    /// <summary>Whether a login has been successfully completed this session.</summary>
    public bool IsAuthenticated => TryGet("is_authenticated", out var v) &&
                                   bool.TryParse(v, out var b) && b;

    /// <summary>URL navigated to after successful login.</summary>
    public string? PostLoginUrl => TryGet("post_login_url", out var v) ? v : null;

    /// <summary>Tries to get a context value by key.</summary>
    public bool TryGet(string key, out string value)
    {
        return _store.TryGetValue(key, out value!);
    }

    /// <summary>Gets a context value by key, returning null if not present.</summary>
    public string? Get(string key) => _store.TryGetValue(key, out var v) ? v : null;

    /// <summary>Returns a snapshot of all keys present in this context.</summary>
    public IReadOnlyDictionary<string, string> Snapshot =>
        new Dictionary<string, string>(_store, StringComparer.OrdinalIgnoreCase);

    /// <summary>Creates a new context by applying a set of patches to this one.</summary>
    public AgentContext Apply(IEnumerable<ContextPatch> patches)
    {
        var next = new Dictionary<string, string>(_store, StringComparer.OrdinalIgnoreCase);
        foreach (var patch in patches)
        {
            switch (patch.Operation)
            {
                case ContextPatchOperation.AddOrUpdate:
                    next[patch.Key] = patch.Value ?? string.Empty;
                    break;
                case ContextPatchOperation.Remove:
                    next.Remove(patch.Key);
                    break;
            }
        }
        return new AgentContext(next);
    }

    private IReadOnlyList<string> GetList(string key)
    {
        if (!_store.TryGetValue(key, out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return [];
        }

        return raw.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }
}
