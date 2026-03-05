namespace RTFMv2.Agents.Models;

/// <summary>
/// A single streaming feedback event emitted by the AgentManager during execution.
/// Used with <see cref="IProgress{T}"/> to notify callers (UI, console) of progress.
/// </summary>
public sealed record ManagerProgressUpdate(
    DateTimeOffset Timestamp,
    string Phase,
    string Message,
    CorrelationIds CorrelationIds)
{
    public override string ToString() =>
        $"[{Timestamp:HH:mm:ss}] [{Phase}] {Message}";
}
