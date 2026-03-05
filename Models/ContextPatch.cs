namespace RTFMv2.Agents.Models;

/// <summary>Operations that can be applied to the shared AgentContext.</summary>
public enum ContextPatchOperation
{
    AddOrUpdate,
    Remove
}

/// <summary>
/// A proposed change to the shared AgentContext. Tools and Tasks must not mutate
/// global state directly — they return ContextPatch proposals which AgentManager
/// applies in a controlled, auditable way.
/// </summary>
public sealed record ContextPatch(
    ContextPatchOperation Operation,
    string Key,
    string? Value = null)
{
    public static ContextPatch Set(string key, string value) =>
        new(ContextPatchOperation.AddOrUpdate, key, value);

    public static ContextPatch Remove(string key) =>
        new(ContextPatchOperation.Remove, key, null);
}
