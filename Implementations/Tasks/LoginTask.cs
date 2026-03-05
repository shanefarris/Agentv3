using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;

namespace RTFMv2.Agents.Implementations.Tasks;

/// <summary>
/// LoginTask orchestrates authentication against a web application.
///
/// Objective: Authenticate to a target URL with provided credentials.
///
/// Success criteria: Post-login cookies captured AND the URL changed after submission
/// (indicating a redirect to an authenticated area).
///
/// Allowed tools: SeleniumLoginTool (attempts first; additional tools can be added later).
///
/// On failure: Records what was attempted and why it failed in the TaskEvidenceRecord.
/// </summary>
public sealed class LoginTask : TaskBase
{
    private const string SeleniumToolId = "selenium-login-tool";

    public LoginTask(AuditLogger logger, ToolRegistry toolRegistry)
        : base(logger, toolRegistry) { }

    public override TaskMetadata Metadata => new(
        TaskId: "login-task",
        Name: "Web Application Login",
        Category: "authentication",
        Description: "Authenticates to a web application using provided credentials. " +
                     "Captures cookies and post-login state for use by downstream tasks.",
        RequiredContextKeys: ["url", "username", "password"],
        SuccessCriteria:
        [
            "Authentication cookies captured.",
            "Post-login URL differs from login page URL (redirect detected)."
        ],
        FailureCriteria:
        [
            "Login form not found on the target page.",
            "All login tools exhausted without success.",
            "URL unchanged after submission with error indicators present."
        ],
        AllowedToolIds: [SeleniumToolId],
        Impact: ImpactLevel.ActiveLow,
        MaxToolRetries: 1,
        MaxDuration: TimeSpan.FromMinutes(3));

    protected override bool ValidatePreconditions(TaskRunRequest request, AgentContext context, out string error)
    {
        foreach (var key in new[] { "url", "username", "password" })
        {
            if (!TryGetInput(request, key, out _))
            {
                error = $"Required input '{key}' is missing.";
                return false;
            }
        }

        if (TryGetInput(request, "url", out var url) && !Uri.TryCreate(url, UriKind.Absolute, out _))
        {
            error = $"Input 'url' is not a valid absolute URL: {url}";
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
        var targetUrl = request.Inputs.GetValueOrDefault("url", string.Empty);
        var username = request.Inputs.GetValueOrDefault("username", string.Empty);
        var accountLabel = request.Inputs.GetValueOrDefault("login_account", username);

        var tool = GetAllowedTool(SeleniumToolId, ids);
        if (tool is null)
        {
            return TaskRunResult.Failure("login-task", TaskRunStatus.Failed,
                $"Tool '{SeleniumToolId}' is not available.", ids, startedAt);
        }

        evidenceRecord.AddDecision($"Selected tool: {SeleniumToolId}");
        ReportProgress(progress, "tool-start", $"Executing '{tool.Metadata.Name}'.", ids);
        evidenceRecord.AddFact($"Login attempt: account '{accountLabel}' on '{targetUrl}'.");
        Logger.Info($"LoginTask attempt: url='{targetUrl}', account='{accountLabel}'", ids);
        Logger.Info($"LoginTask: executing {SeleniumToolId}", ids);

        var toolRequest = new ToolRunRequest(
            SeleniumToolId,
            request.Inputs,
            request.SafetyPolicy,
            ids,
            request.WorkingDirectory);

        var toolResult = await tool.ExecuteAsync(toolRequest, context, cancellationToken).ConfigureAwait(false);
        evidenceRecord.AddToolRun(toolResult);
        Logger.Info($"LoginTask result: status={toolResult.Status} url='{targetUrl}' account='{accountLabel}'", ids);

        ReportProgress(progress, "tool-complete",
            $"Tool '{tool.Metadata.Name}' completed: {toolResult.Status}.", ids);

        if (toolResult.IsSuccess)
        {
            evidenceRecord.AddFact("Login succeeded using Selenium GeckoDriver.");
            evidenceRecord.AddFact($"Login succeeded: account '{accountLabel}' on '{targetUrl}'.");

            if (toolResult.ParsedData?.TryGetValue("postLoginUrl", out var postUrl) == true)
            {
                evidenceRecord.AddFact($"Post-login URL: {postUrl}");
            }

            var contextPatches = toolResult.ContextPatches.ToList();

            var summary = new TaskExecutionSummary(
                FinalStatus: TaskRunStatus.Succeeded,
                WhatAttempted: $"Attempted web login using Selenium headless Firefox for account '{accountLabel}' at '{targetUrl}'.",
                KeyFindings: evidenceRecord.KeyFacts,
                WhySucceededOrFailed: $"Login succeeded for account '{accountLabel}' at '{targetUrl}': cookies captured and URL redirect detected.",
                RecommendedNextTasks: ["web-crawl-task", "parameter-investigation-task"],
                ContextPatchProposals: contextPatches);

            return BuildSuccess("login-task", evidenceRecord, summary, contextPatches, ids, startedAt);
        }

        // Login failed
        var failReason = toolResult.Error?.Message ?? "Tool returned failure status without a specific error.";
        evidenceRecord.AddDecision($"Tool failed: {failReason}");
        evidenceRecord.AddFact($"Login failed: account '{accountLabel}' at '{targetUrl}' — {failReason}");

        var failSummary = new TaskExecutionSummary(
            FinalStatus: TaskRunStatus.Failed,
            WhatAttempted: $"Attempted web login using Selenium headless Firefox for account '{accountLabel}' at '{targetUrl}'.",
            KeyFindings: evidenceRecord.KeyFacts,
            WhySucceededOrFailed: $"Login failed for account '{accountLabel}' at '{targetUrl}': {failReason}",
            RecommendedNextTasks: [],
            ContextPatchProposals: []);

        return BuildFailure("login-task", TaskRunStatus.Failed, evidenceRecord, failSummary, [], ids, startedAt);
    }
}
