using RTFMv2.Agents.Abstractions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;

namespace RTFMv2.Agents.Tools;

/// <summary>
/// Abstract base class for all Tool implementations.
/// Handles common concerns: prerequisite validation, retry logic across command templates,
/// audit logging, and ensuring structured results are always returned.
/// Subclasses implement the actual execution logic.
/// </summary>
public abstract class ToolBase : ITool
{
    protected readonly AuditLogger Logger;
    protected readonly ProcessRunner ProcessRunner;

    protected ToolBase(AuditLogger logger, ProcessRunner processRunner)
    {
        Logger = logger;
        ProcessRunner = processRunner;
    }

    public abstract ToolMetadata Metadata { get; }

    /// <summary>
    /// Override to implement prerequisite checks (e.g., binary presence).
    /// Default: always ready.
    /// </summary>
    public virtual bool ValidatePrerequisites(out string reason)
    {
        reason = string.Empty;
        return true;
    }

    /// <summary>
    /// Dry-run: describe what would be executed without actually running anything.
    /// Override to provide a meaningful description. Default returns metadata summary.
    /// </summary>
    public virtual Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        var summary = $"[DRY-RUN] Tool '{Metadata.ToolId}' would execute with inputs: " +
                      string.Join(", ", request.Inputs.Select(kv => $"{kv.Key}={kv.Value}"));
        var result = new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run description", summary)],
            summary,
            null,
            null,
            [],
            [],
            [],
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow,
            request.CorrelationIds);
        return Task.FromResult(result);
    }

    /// <summary>
    /// Main execution entry point. Validates prerequisites, then delegates to
    /// <see cref="ExecuteCoreAsync"/>. Catches unhandled exceptions and wraps them
    /// in a structured failure result — tools must never propagate exceptions.
    /// </summary>
    public async Task<ToolRunResult> ExecuteAsync(
        ToolRunRequest request,
        AgentContext context,
        CancellationToken cancellationToken = default)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var ids = request.CorrelationIds.WithNewToolRun();

        Logger.Info($"Tool '{Metadata.ToolId}' starting.", ids);

        if (!ValidatePrerequisites(out var prereqReason))
        {
            Logger.Warning($"Tool '{Metadata.ToolId}' prerequisites not met: {prereqReason}", ids);
            return ToolRunResult.NotApplicable(Metadata.ToolId, prereqReason, ids);
        }

        try
        {
            var result = await ExecuteCoreAsync(request, context, ids, cancellationToken).ConfigureAwait(false);
            Logger.ToolExecuted(
                Metadata.ToolId,
                GetCommandSummary(request),
                result.IsSuccess,
                result.RawOutput,
                result.Evidence,
                ids);
            return result;
        }
        catch (OperationCanceledException)
        {
            Logger.Warning($"Tool '{Metadata.ToolId}' was cancelled.", ids);
            return ToolRunResult.Failure(Metadata.ToolId, ToolRunStatus.Timeout,
                "Tool execution was cancelled.", string.Empty, ids, startedAt);
        }
        catch (Exception ex)
        {
            Logger.Error($"Tool '{Metadata.ToolId}' threw an unhandled exception.", ids, ex);
            return ToolRunResult.Failure(Metadata.ToolId, ToolRunStatus.Failed,
                $"Unhandled exception: {ex.Message}", string.Empty, ids, startedAt);
        }
    }

    /// <summary>Core execution logic. Subclasses implement this.</summary>
    protected abstract Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken);

    /// <summary>Returns a safe command summary for logging (no sensitive values).</summary>
    protected virtual string GetCommandSummary(ToolRunRequest request) =>
        $"tool={Metadata.ToolId}";

    /// <summary>Helper to check if a required input is present.</summary>
    protected static bool TryGetInput(ToolRunRequest request, string key, out string value) =>
        request.Inputs.TryGetValue(key, out value!) && !string.IsNullOrWhiteSpace(value);

    /// <summary>Builds a basic successful ToolRunResult.</summary>
    protected ToolRunResult BuildSuccess(
        IReadOnlyList<EvidenceArtifact> evidence,
        string rawOutput,
        IReadOnlyDictionary<string, string>? parsedData,
        IReadOnlyList<ContextPatch> contextPatches,
        IReadOnlyList<string> recommendations,
        CorrelationIds ids,
        DateTimeOffset startedAt) =>
        new(
            Metadata.ToolId,
            ToolRunStatus.Success,
            evidence,
            rawOutput,
            parsedData,
            null,
            recommendations,
            contextPatches,
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            ids);

    /// <summary>Builds a failure ToolRunResult.</summary>
    protected ToolRunResult BuildFailure(
        ToolRunStatus status,
        string errorMessage,
        string rawOutput,
        CorrelationIds ids,
        DateTimeOffset startedAt,
        string? likelyCause = null) =>
        new(
            Metadata.ToolId,
            status,
            [],
            rawOutput,
            null,
            new ToolRunError("ExecutionError", errorMessage, likelyCause),
            [],
            [],
            [],
            startedAt,
            DateTimeOffset.UtcNow,
            ids);
}
