using System.Text.Json;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// Detects probable target OS and web server using previously captured response headers.
/// </summary>
public sealed class DetectOsTask : TaskBase
{
    private const string HeaderFingerprintToolId = "header-os-fingerprint-tool";
    private const string HeaderArtifactsContextKey = "header_artifacts_json";
    private const int MinHeaderArtifactsRequired = 2;

    public DetectOsTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "detect-os-task",
        Name: "Detect OS Task",
        Category: "reconnaissance",
        Description: "Infers probable target OS and web server from captured response headers.",
        RequiredContextKeys: [],
        SuccessCriteria:
        [
            "Header artifacts are available for analysis.",
            "Header fingerprint tool runs and returns normalized OS/web-server data."
        ],
        FailureCriteria:
        [
            "No header artifacts are available in context.",
            "Fewer than the minimum required header artifacts are available.",
            "Header fingerprint tool fails."
        ],
        AllowedToolIds: [HeaderFingerprintToolId],
        Impact: ImpactLevel.Passive,
        MaxToolRetries: 0,
        MaxDuration: TimeSpan.FromMinutes(2));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        var headersJson = ResolveHeaderArtifactsJson(request, context);
        if (string.IsNullOrWhiteSpace(headersJson))
        {
            error = $"No '{HeaderArtifactsContextKey}' found in context/input. Header collection must run first.";
            return false;
        }

        var count = CountHeaderArtifacts(headersJson);
        if (count < MinHeaderArtifactsRequired)
        {
            error = $"Insufficient header artifacts for OS detection. Required at least {MinHeaderArtifactsRequired}, got {count}.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    protected override async Task<TaskRunResult> ExecuteCoreAsync(
        TaskRunRequest request,
        AgentContext context,
        TaskEvidenceRecord evidenceRecord,
        CorrelationIds ids,
        IProgress<ManagerProgressUpdate>? progress,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var headersJson = ResolveHeaderArtifactsJson(request, context) ?? string.Empty;
        var headerCount = CountHeaderArtifacts(headersJson);

        var tool = GetAllowedTool(HeaderFingerprintToolId, ids);
        if (tool is null)
        {
            var missingToolSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: "Attempted passive OS/web-server detection from captured headers.",
                KeyFindings: [],
                WhySucceededOrFailed: $"Required tool '{HeaderFingerprintToolId}' is not registered.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("detect-os-task", TaskRunStatus.Failed, evidenceRecord, missingToolSummary, [], ids, startedAt);
        }

        evidenceRecord.AddDecision($"Using {headerCount} header artifact(s) for OS/web-server detection.");
        ReportProgress(progress, "tool-start", "Detect OS: running header fingerprint tool.", ids);

        var toolInputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["headerArtifactsJson"] = headersJson,
            ["minHeaderArtifacts"] = MinHeaderArtifactsRequired.ToString()
        };

        var toolResult = await tool.ExecuteAsync(
                new ToolRunRequest(tool.Metadata.ToolId, toolInputs, request.SafetyPolicy, ids, request.WorkingDirectory),
                context,
                cancellationToken)
            .ConfigureAwait(false);

        evidenceRecord.AddToolRun(toolResult);
        ReportProgress(progress, "tool-complete", $"Header fingerprint tool completed with status {toolResult.Status}.", ids);

        if (!toolResult.IsSuccess)
        {
            var failSummary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Failed,
                WhatAttempted: $"Passive OS/web-server detection from {headerCount} header artifact(s).",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: $"Header fingerprint tool failed with status {toolResult.Status}.",
                RecommendedNextTasks: [],
                ContextPatchProposals: []);

            return BuildFailure("detect-os-task", TaskRunStatus.Failed, evidenceRecord, failSummary, [], ids, startedAt);
        }

        var detectedOs = toolResult.ParsedData?.GetValueOrDefault("detectedOs") ?? "unknown";
        var detectedOsConfidence = ParseNonNegativeInt(toolResult.ParsedData?.GetValueOrDefault("detectedOsConfidence"));
        var detectedWebServer = toolResult.ParsedData?.GetValueOrDefault("detectedWebServer") ?? "unknown";
        var detectedWebServerConfidence = ParseNonNegativeInt(toolResult.ParsedData?.GetValueOrDefault("detectedWebServerConfidence"));
        var responseHeadersAnalysed = ParseNonNegativeInt(toolResult.ParsedData?.GetValueOrDefault("responseHeadersAnalysed"));
        var fingerprintJson = toolResult.ParsedData?.GetValueOrDefault("fingerprintJson") ?? "{}";

        evidenceRecord.AddFact($"Header artifacts analyzed: {headerCount}");
        evidenceRecord.AddFact($"Response headers parsed: {responseHeadersAnalysed}");
        evidenceRecord.AddFact($"Detected OS: {detectedOs} ({detectedOsConfidence}%)");
        evidenceRecord.AddFact($"Detected web server: {detectedWebServer} ({detectedWebServerConfidence}%)");

        var contextPatches = new List<ContextPatch>
        {
            ContextPatch.Set("detected_os", detectedOs),
            ContextPatch.Set("detected_os_confidence", detectedOsConfidence.ToString()),
            ContextPatch.Set("detected_web_server", detectedWebServer),
            ContextPatch.Set("detected_web_server_confidence", detectedWebServerConfidence.ToString()),
            ContextPatch.Set("os_web_fingerprint_json", fingerprintJson)
        };

        var summary = new TaskExecutionSummary(
            FinalStatus: TaskRunStatus.Succeeded,
            WhatAttempted: $"Passive OS/web-server detection from {headerCount} captured header artifact(s).",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed: $"Detection completed. OS={detectedOs} ({detectedOsConfidence}%), " +
                                   $"WebServer={detectedWebServer} ({detectedWebServerConfidence}%).",
            RecommendedNextTasks: ["client-side-investigator-task"],
            ContextPatchProposals: contextPatches);

        return BuildSuccess("detect-os-task", evidenceRecord, summary, contextPatches, ids, startedAt);
    }

    private static string? ResolveHeaderArtifactsJson(TaskRunRequest request, AgentContext context)
    {
        var fromContext = context.Get(HeaderArtifactsContextKey);
        if (!string.IsNullOrWhiteSpace(fromContext))
            return fromContext;

        return request.Inputs.TryGetValue("headerArtifactsJson", out var fromInput) &&
               !string.IsNullOrWhiteSpace(fromInput)
            ? fromInput
            : null;
    }

    private static int CountHeaderArtifacts(string? headerArtifactsJson)
    {
        if (string.IsNullOrWhiteSpace(headerArtifactsJson))
            return 0;

        try
        {
            using var doc = JsonDocument.Parse(headerArtifactsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return 0;

            var count = 0;
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                    continue;

                var headersText = GetJsonString(item, "HeadersText") ?? GetJsonString(item, "headersText");
                if (!string.IsNullOrWhiteSpace(headersText))
                    count++;
            }

            return count;
        }
        catch
        {
            return 0;
        }
    }

    private static string? GetJsonString(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out var exact))
            return exact.ValueKind == JsonValueKind.String ? exact.GetString() : exact.ToString();

        foreach (var prop in obj.EnumerateObject())
        {
            if (!prop.Name.Equals(propertyName, StringComparison.OrdinalIgnoreCase))
                continue;
            return prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() : prop.Value.ToString();
        }

        return null;
    }

    private static int ParseNonNegativeInt(string? raw)
    {
        if (!int.TryParse(raw, out var value))
            return 0;
        return Math.Max(0, value);
    }
}
