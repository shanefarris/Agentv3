using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Models;

/// <summary>
/// Structured result returned by every tool execution.
/// Tools must always return this — never throw and lose context.
/// </summary>
public sealed record ToolRunResult(
    string ToolId,
    ToolRunStatus Status,
    IReadOnlyList<EvidenceArtifact> Evidence,
    string RawOutput,
    IReadOnlyDictionary<string, string>? ParsedData,
    ToolRunError? Error,
    IReadOnlyList<string> Recommendations,
    IReadOnlyList<ContextPatch> ContextPatches,
    IReadOnlyList<string> TemplatesAttempted,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    CorrelationIds CorrelationIds)
{
    public bool IsSuccess => Status == ToolRunStatus.Success;

    public static ToolRunResult Failure(
        string toolId,
        ToolRunStatus status,
        string errorMessage,
        string rawOutput,
        CorrelationIds correlationIds,
        DateTimeOffset startedAt) =>
        new(
            toolId,
            status,
            [],
            rawOutput,
            null,
            new ToolRunError("ExecutionError", errorMessage, null),
            [],
            [],
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            correlationIds);

    public static ToolRunResult NotApplicable(string toolId, string reason, CorrelationIds correlationIds) =>
        Failure(toolId, ToolRunStatus.NotApplicable, reason, string.Empty, correlationIds, DateTimeOffset.UtcNow);
}

/// <summary>Structured error information when a tool fails.</summary>
public sealed record ToolRunError(
    string ErrorType,
    string Message,
    string? LikelyCause);
