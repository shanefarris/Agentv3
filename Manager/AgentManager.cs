using System.Text.Json;
using System.Text;
using System.Text.RegularExpressions;
using RTFMv2.Agents.Abstractions;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Registry;
using RTFMv2.Core.AI;
using RTFMv2.Core.Models;

namespace RTFMv2.Agents.Manager;

/// <summary>
/// The AgentManager is the orchestration and governance layer of RTFMv2.Agents.
/// It is the sole public entry point for callers (UI, console, API).
///
/// Responsibilities:
/// - Parses and routes user prompts to the correct Agent(s) using AI reasoning
/// - Maintains a per-run InMemoryDataStore for all collected intelligence
/// - Writes a complete audit trail to a text log file via AuditLogger
/// - Streams real-time progress updates to the caller via IProgress
/// - Aggregates Agent results into a structured, machine-readable ManagerRunResult
/// - Performs AI oversight validation on the final conclusions
/// </summary>
public sealed class AgentManager : IAgentManager
{
    private readonly AgentRegistry _agentRegistry;
    private readonly AuditLogger _auditLogger;
    private readonly IAiManager _aiManager;
    private readonly AiSettings _aiSettings;
    private readonly string _workingDirectory;

    public AgentManager(
        AgentRegistry agentRegistry,
        AuditLogger auditLogger,
        IAiManager aiManager,
        AiSettings aiSettings,
        string workingDirectory)
    {
        _agentRegistry = agentRegistry;
        _auditLogger = auditLogger;
        _aiManager = aiManager;
        _aiSettings = aiSettings;
        _workingDirectory = workingDirectory;
    }

    /// <inheritdoc/>
    public async Task<ManagerRunResult> HandlePromptAsync(
        string prompt,
        IReadOnlyDictionary<string, string>? sessionInputs = null,
        IProgress<ManagerProgressUpdate>? progress = null,
        Func<string, Task<string>>? userInputCallback = null,
        CancellationToken cancellationToken = default)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var ids = CorrelationIds.NewRequest();
        var dataStore = new InMemoryDataStore();

        _auditLogger.Info($"AgentManager starting. RequestId={ids.RequestId}", ids);
        _auditLogger.Info($"Prompt: {prompt}", ids);
        ReportProgress(progress, "start", "AgentManager received prompt.", ids);

        try
        {
            // Step 1: Route the prompt to the appropriate agent(s)
            ReportProgress(progress, "routing", "Analyzing prompt and selecting agent.", ids);
            var routingDecision = await RoutePromptAsync(prompt, ids, cancellationToken).ConfigureAwait(false);
            _auditLogger.RoutingDecision(routingDecision.Reason, ids);

            if (routingDecision.AgentId is null)
            {
                _auditLogger.Warning($"No agent could be selected: {routingDecision.Reason}", ids);
                ReportProgress(progress, "routing-failed", routingDecision.Reason, ids);
                return BuildFailureResult(prompt, routingDecision.Reason, ids, startedAt);
            }

            var selectedAgent = _agentRegistry.Get(routingDecision.AgentId);
            if (selectedAgent is null)
            {
                var msg = $"Routing selected agent '{routingDecision.AgentId}' but it was not found in the registry.";
                _auditLogger.Warning(msg, ids);
                return BuildFailureResult(prompt, msg, ids, startedAt);
            }

            ReportProgress(progress, "routing", $"Routed to agent '{selectedAgent.Metadata.Name}': {routingDecision.Reason}", ids);

            // Step 2: Parse inputs from the prompt, then merge explicit session inputs (which take priority)
            var inputs = ParseInputsFromPrompt(prompt);
            if (sessionInputs?.Count > 0)
            {
                var merged = new Dictionary<string, string>(inputs, StringComparer.OrdinalIgnoreCase);
                foreach (var kv in sessionInputs)
                    if (!string.IsNullOrWhiteSpace(kv.Value))
                        merged[kv.Key] = kv.Value;
                inputs = merged;
            }

            if (userInputCallback is not null)
            {
                inputs = await EnrichMissingInputsAsync(
                    inputs, selectedAgent, progress, ids, userInputCallback, cancellationToken)
                    .ConfigureAwait(false);
            }

            // Step 3: Execute the selected agent
            var context = new AgentContext();
            var safetyPolicy = SafetyPolicy.Default;
            var agentRequest = new AgentRunRequest(
                routingDecision.AgentId,
                prompt,
                inputs,
                safetyPolicy,
                ids,
                _workingDirectory);

            var agentResult = await selectedAgent.ExecuteAsync(agentRequest, context, progress, cancellationToken)
                .ConfigureAwait(false);

            // Step 4: Store results in data store
            StoreAgentResults(agentResult, dataStore, ids);

            // Step 5: AI oversight validation
            ReportProgress(progress, "oversight", "Performing AI oversight validation.", ids);
            var oversightSummary = await PerformOversightAsync(prompt, agentResult, ids, cancellationToken)
                .ConfigureAwait(false);
            _auditLogger.AiDecision($"Oversight: {oversightSummary}", ids);

            // Step 6: Build consolidated result
            var findings = dataStore.GetConsolidatedFindings();
            var artifacts = dataStore.GetArtifacts();
            var overallStatus = agentResult.Status;
            var summary = BuildHighLevelSummary(prompt, agentResult, findings, oversightSummary);
            if (ShouldGenerateReport(prompt, inputs))
            {
                ReportProgress(progress, "report", "Generating final run report from collected evidence.", ids);
                var generatedReport = await GenerateRunReportAsync(
                        prompt, agentResult, findings, artifacts, oversightSummary, ids, cancellationToken)
                    .ConfigureAwait(false);

                if (!string.IsNullOrWhiteSpace(generatedReport))
                {
                    summary = $"{summary}\n\n---\n\n{generatedReport.Trim()}";
                    _auditLogger.AiDecision("Generated run report included in result summary.", ids);
                }
            }

            _auditLogger.Info($"AgentManager completed. Status={overallStatus}", ids);
            ReportProgress(progress, "complete", $"Completed. Status: {overallStatus}", ids);

            return new ManagerRunResult(
                prompt,
                overallStatus,
                [agentResult],
                findings,
                artifacts,
                summary,
                _auditLogger.LogFilePath,
                agentResult.ConfidenceScore,
                ids,
                startedAt,
                DateTimeOffset.UtcNow);
        }
        catch (OperationCanceledException)
        {
            _auditLogger.Warning("AgentManager run was cancelled.", ids);
            ReportProgress(progress, "cancelled", "Run was cancelled.", ids);
            return BuildFailureResult(prompt, "Run was cancelled by the caller.", ids, startedAt,
                AgentRunStatus.Aborted);
        }
        catch (Exception ex)
        {
            _auditLogger.Error("AgentManager encountered an unhandled exception.", ids, ex);
            return BuildFailureResult(prompt, $"Unhandled exception: {ex.Message}", ids, startedAt);
        }
    }

    // --- Routing ---

    private async Task<RoutingDecision> RoutePromptAsync(
        string prompt,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var agents = _agentRegistry.GetAll();
        if (agents.Count == 0)
        {
            return new RoutingDecision(null, "No agents are registered.");
        }

        if (agents.Count == 1)
        {
            return new RoutingDecision(agents[0].Metadata.AgentId,
                $"Only one agent registered: '{agents[0].Metadata.Name}'.");
        }

        // Use AI to select the best agent
        var capabilitySummary = _agentRegistry.BuildCapabilitySummary();
        var routingPrompt =
            $"You are a routing assistant for a penetration testing framework. " +
            $"Available agents: {capabilitySummary}. " +
            $"Given this user request: '{prompt}', respond with ONLY the agentId of the most appropriate agent. " +
            $"No explanation, just the agentId string.";

        try
        {
            var responses = await _aiManager.QuickPromptAsync(routingPrompt, _aiSettings)
                .ConfigureAwait(false);

            foreach (var response in responses.Values)
            {
                var candidate = response.Trim().Trim('"').Trim('\'');
                if (_agentRegistry.Get(candidate) is not null)
                {
                    return new RoutingDecision(candidate, $"AI selected agent '{candidate}'.");
                }
            }
        }
        catch (Exception ex)
        {
            _auditLogger.Warning($"AI routing failed, using fallback: {ex.Message}", ids);
        }

        // Fallback: keyword matching
        foreach (var agent in agents)
        {
            var keywords = agent.Metadata.Domain.Split(' ', ',', ';', '|');
            if (keywords.Any(kw => prompt.Contains(kw, StringComparison.OrdinalIgnoreCase)))
            {
                return new RoutingDecision(agent.Metadata.AgentId,
                    $"Keyword match on domain '{agent.Metadata.Domain}'.");
            }
        }

        // Last resort: first registered agent
        return new RoutingDecision(agents[0].Metadata.AgentId,
            $"No specific match found; defaulting to '{agents[0].Metadata.Name}'.");
    }

    // --- Missing-Input Enrichment ---

    /// <summary>
    /// Maps well-known input keys to the human-readable question shown to the user.
    /// </summary>
    private static readonly IReadOnlyDictionary<string, string> InputQuestions =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["url"]      = "What is the target URL? (e.g. https://target/login)",
            ["username"] = "What username should be used?",
            ["password"] = "What password should be used?",
        };

    /// <summary>
    /// For each required input declared by the selected agent that is absent from
    /// <paramref name="inputs"/>, calls <paramref name="callback"/> to obtain it from the user.
    /// </summary>
    private async Task<IReadOnlyDictionary<string, string>> EnrichMissingInputsAsync(
        IReadOnlyDictionary<string, string> inputs,
        IAgent selectedAgent,
        IProgress<ManagerProgressUpdate>? progress,
        CorrelationIds ids,
        Func<string, Task<string>> callback,
        CancellationToken cancellationToken)
    {
        var enriched = new Dictionary<string, string>(inputs, StringComparer.OrdinalIgnoreCase);

        foreach (var key in selectedAgent.Metadata.RequiredInputs)
        {
            if (enriched.TryGetValue(key, out var existing) && !string.IsNullOrWhiteSpace(existing))
                continue;

            if (cancellationToken.IsCancellationRequested)
                break;

            var question = InputQuestions.TryGetValue(key, out var q) ? q : $"Please provide '{key}':";

            _auditLogger.Info($"AgentManager: requesting missing input '{key}' from user.", ids);
            ReportProgress(progress, "input-required", question, ids);

            var answer = await callback(question).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(answer))
            {
                enriched[key] = answer.Trim();
                _auditLogger.Info($"AgentManager: received user input for '{key}'.", ids);
            }
        }

        return enriched;
    }

    // --- Input Parsing ---

    /// <summary>
    /// Extracts structured inputs from a natural-language prompt.
    /// Looks for common patterns: URL, username, password.
    /// </summary>
    private static IReadOnlyDictionary<string, string> ParseInputsFromPrompt(string prompt)
    {
        var inputs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // URL extraction
        var words = prompt.Split(' ', '\t', '\n', '\r');
        var url = words.FirstOrDefault(w =>
            w.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            w.StartsWith("https://", StringComparison.OrdinalIgnoreCase));
        if (url is not null)
        {
            inputs["url"] = url.TrimEnd(',', '.');
        }

        // Username extraction: "username <value>", "user <value>", "user: <value>"
        inputs.TryAddFromPattern(prompt, ["username", "user"], "username");

        // Password extraction: "password <value>", "pass <value>", "password: <value>"
        inputs.TryAddFromPattern(prompt, ["password", "pass"], "password");

        // Domain extraction: first bare domain token in prompt (e.g., example.com)
        if (!inputs.ContainsKey("domain"))
        {
            var domainMatch = Regex.Match(prompt, @"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b");
            if (domainMatch.Success)
                inputs["domain"] = domainMatch.Value.Trim().TrimEnd('.', ',');
        }

        // Intent extraction: "xss only" mode
        if (WantsOnlyXssTesting(prompt))
        {
            inputs["xss_only"] = "true";
        }

        // Intent extraction: "SQL injection only" mode
        if (WantsOnlySqlInjectionTesting(prompt))
        {
            inputs["sqli_only"] = "true";
        }

        // Intent extraction: "parameter fuzzing only" mode
        if (WantsOnlyFuzzTesting(prompt))
        {
            inputs["fuzz_only"] = "true";
        }

        // Intent extraction: "file upload only" mode
        if (WantsOnlyFileUploadTesting(prompt))
        {
            inputs["upload_only"] = "true";
        }

        // Intent extraction: scanner mode
        if (WantsScannerRequested(prompt))
        {
            inputs["scanner_requested"] = "true";
        }

        if (WantsScannerOnly(prompt))
        {
            inputs["scanner_only"] = "true";
            inputs["scanner_requested"] = "true";
        }

        return inputs;
    }

    private static bool WantsOnlyXssTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("xss only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only xss", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for xss only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test xss", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test for xss", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("xss scan only", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlySqlInjectionTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("sqli only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("sql injection only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only sqli", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only sql injection", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for sql injection only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test sql injection", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("sqlmap only", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlyFuzzTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("fuzz only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only fuzz", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("parameter fuzz only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("parameter fuzzing only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only parameter fuzzing", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test parameter fuzzing only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for parameter fuzzing only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("wfuzz only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("ffuf only", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsOnlyFileUploadTesting(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("file upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only upload", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only file upload", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test file upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("test for file upload only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only test file upload", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsScannerRequested(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("scanner", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("scan with nuclei", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("nuclei scan", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("zap scan", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("vulnerability scan", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("run nuclei", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("run zap", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WantsScannerOnly(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("scanner only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only scanner", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only nuclei", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("nuclei only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only zap", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("zap only", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("only run scanner", StringComparison.OrdinalIgnoreCase);
    }

    // --- Data Store Population ---

    private static void StoreAgentResults(AgentRunResult agentResult, InMemoryDataStore dataStore, CorrelationIds ids)
    {
        foreach (var artifact in agentResult.EvidenceRefs)
        {
            dataStore.StoreArtifact(artifact);
        }

        foreach (var finding in agentResult.KeyFindings)
        {
            dataStore.StoreFinding(
                agentResult.CorrelationIds.TaskRunId,
                agentResult.AgentId,
                "AgentFinding",
                finding);
        }

        dataStore.StoreAgentSummary(
            agentResult.AgentId,
            agentResult.Status.ToString(),
            agentResult.Summary.FinalDecision,
            agentResult.CorrelationIds);

        foreach (var taskResult in agentResult.TaskHistory)
        {
            dataStore.StoreTaskSummary(
                taskResult.TaskId,
                agentResult.AgentId,
                taskResult.Status.ToString(),
                taskResult.Summary.WhySucceededOrFailed,
                taskResult.CorrelationIds);

            foreach (var toolRun in taskResult.EvidenceRecord.ToolRuns)
            {
                var commandArtifacts = toolRun.Evidence
                    .Where(a => a.Type == ArtifactType.Command &&
                                (!string.IsNullOrWhiteSpace(a.InlineData) || !string.IsNullOrWhiteSpace(a.FilePath)))
                    .ToList();

                var command = commandArtifacts.Count > 0
                    ? string.Join(" | ", commandArtifacts.Select(a => a.Description))
                    : toolRun.TemplatesAttempted.Count > 0
                    ? string.Join(" → ", toolRun.TemplatesAttempted)
                    : toolRun.ToolId;

                var outputBuilder = new StringBuilder();
                if (!string.IsNullOrWhiteSpace(toolRun.RawOutput))
                {
                    outputBuilder.AppendLine("Raw output:");
                    outputBuilder.AppendLine(toolRun.RawOutput.TrimEnd());
                }

                foreach (var commandArtifact in commandArtifacts)
                {
                    if (outputBuilder.Length > 0)
                    {
                        outputBuilder.AppendLine();
                        outputBuilder.AppendLine(new string('─', 60));
                    }

                    outputBuilder.AppendLine($"Command artifact: {commandArtifact.Description}");
                    if (!string.IsNullOrWhiteSpace(commandArtifact.InlineData))
                        outputBuilder.AppendLine(commandArtifact.InlineData.TrimEnd());
                    else if (!string.IsNullOrWhiteSpace(commandArtifact.FilePath))
                        outputBuilder.AppendLine($"file: {commandArtifact.FilePath}");
                }

                dataStore.StoreToolLog(
                    toolRun.ToolId,
                    taskResult.TaskId,
                    command,
                    outputBuilder.Length > 0 ? outputBuilder.ToString().TrimEnd() : toolRun.RawOutput,
                    toolRun.IsSuccess,
                    toolRun.CorrelationIds);

                // Persist discovered URLs from web-crawl tools
                if (toolRun.ParsedData?.TryGetValue("discoveredUrlsJson", out var urlsJson) == true
                    && !string.IsNullOrEmpty(urlsJson))
                {
                    try
                    {
                        var urls = JsonSerializer.Deserialize<List<string>>(urlsJson) ?? [];
                        foreach (var url in urls)
                            dataStore.StoreUrl(taskResult.TaskId, toolRun.ToolId, url, "web-crawl-discovery");
                    }
                    catch
                    {
                        // Ignore JSON parse errors — do not disrupt the store operation
                    }
                }
            }

            foreach (var patch in taskResult.ContextPatches)
            {
                if (!patch.Key.Equals("auth_cookies", StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(patch.Value))
                {
                    continue;
                }

                foreach (var cookie in patch.Value
                    .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var separator = cookie.IndexOf('=');
                    if (separator <= 0)
                        continue;

                    var name = cookie[..separator].Trim();
                    var value = cookie[(separator + 1)..].Trim();
                    if (string.IsNullOrWhiteSpace(name))
                        continue;

                    dataStore.StoreCookie(taskResult.TaskId, "context-patch", name, value, isAuth: true, source: "context:auth_cookies");
                }
            }
        }
    }

    // --- AI Oversight ---

    private async Task<string> PerformOversightAsync(
        string prompt,
        AgentRunResult agentResult,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var oversightPrompt =
            $"You are a quality control reviewer for a penetration testing framework. " +
            $"Original request: '{prompt}'. " +
            $"Agent status: {agentResult.Status}. " +
            $"Key findings: {string.Join("; ", agentResult.KeyFindings.Take(5))}. " +
            $"Provide a 1-sentence validation: does the outcome match the request? Answer with 'Validated: ...' or 'Concern: ...'.";

        try
        {
            var responses = await _aiManager.QuickPromptAsync(oversightPrompt, _aiSettings)
                .ConfigureAwait(false);
            return responses.Values.FirstOrDefault() ?? "Oversight unavailable.";
        }
        catch
        {
            return "Oversight skipped (AI unavailable).";
        }
    }

    private async Task<string> GenerateRunReportAsync(
        string prompt,
        AgentRunResult agentResult,
        IReadOnlyList<string> findings,
        IReadOnlyList<EvidenceArtifact> artifacts,
        string oversightSummary,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        try
        {
            var taskSummaries = agentResult.TaskHistory
                .OrderBy(t => t.StartedAt)
                .Select(t => $"- [{t.Status}] {t.TaskId} | {t.StartedAt:HH:mm:ss} -> {t.CompletedAt:HH:mm:ss} | attempted: {t.Summary.WhatAttempted} | outcome: {t.Summary.WhySucceededOrFailed}")
                .ToList();

            var toolTimeline = new List<string>();
            foreach (var task in agentResult.TaskHistory.OrderBy(t => t.StartedAt))
            {
                foreach (var run in task.EvidenceRecord.ToolRuns.OrderBy(r => r.StartedAt).Take(25))
                {
                    var commandArtifact = run.Evidence.FirstOrDefault(a =>
                        a.Type == ArtifactType.Command &&
                        (!string.IsNullOrWhiteSpace(a.InlineData) || !string.IsNullOrWhiteSpace(a.Description)));

                    var command = ExtractCommandLine(commandArtifact?.InlineData) ?? commandArtifact?.Description ?? run.ToolId;
                    var outputSnippet = BuildOutputSnippet(commandArtifact?.InlineData, run.RawOutput, 240);
                    var findingCount = ParseNonNegativeInt(run.ParsedData?.GetValueOrDefault("findingCount"));

                    toolTimeline.Add(
                        $"- task={task.TaskId} | tool={run.ToolId} | status={run.Status} | start={run.StartedAt:HH:mm:ss} | end={run.CompletedAt:HH:mm:ss}\n" +
                        $"  command: {command}\n" +
                        $"  findingCount: {findingCount}\n" +
                        $"  outputSnippet: {outputSnippet}");
                }
            }

            var findingCandidates = new List<string>();
            foreach (var finding in findings.Take(80))
                findingCandidates.Add($"- {finding}");

            foreach (var task in agentResult.TaskHistory)
            {
                foreach (var run in task.EvidenceRecord.ToolRuns)
                {
                    var findingCount = ParseNonNegativeInt(run.ParsedData?.GetValueOrDefault("findingCount"));
                    if (findingCount <= 0)
                        continue;

                    var target = run.ParsedData?.GetValueOrDefault("targetUrl")
                                 ?? run.ParsedData?.GetValueOrDefault("targetDomain")
                                 ?? "?";
                    var parameter = run.ParsedData?.GetValueOrDefault("targetParameter") ?? "?";
                    findingCandidates.Add(
                        $"- Title: {run.ToolId} finding candidate ({findingCount}) | " +
                        $"Description: Task '{task.TaskId}' reported {findingCount} finding(s) for target '{target}' and parameter '{parameter}'.");
                }
            }

            var evidenceTypes = artifacts
                .GroupBy(a => a.Type)
                .Select(g => $"{g.Key}={g.Count()}")
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var reportPrompt = new StringBuilder();
            reportPrompt.AppendLine("You are a security operations report writer.");
            reportPrompt.AppendLine("Write a concise but complete run report in Markdown.");
            reportPrompt.AppendLine("Use ONLY the provided evidence. Do not invent data.");
            reportPrompt.AppendLine("If data is missing, explicitly write 'Not observed in this run'.");
            reportPrompt.AppendLine();
            reportPrompt.AppendLine("Required sections with these exact headings:");
            reportPrompt.AppendLine("1) ## Tools And Techniques Employed");
            reportPrompt.AppendLine("2) ## Findings");
            reportPrompt.AppendLine("3) ## Attack Narrative Timeline");
            reportPrompt.AppendLine("4) ## Conclusion");
            reportPrompt.AppendLine();
            reportPrompt.AppendLine("Formatting requirements:");
            reportPrompt.AppendLine("- In Findings section, each finding must include: Title, Description, Evidence (command + output snippet).");
            reportPrompt.AppendLine("- In Attack Narrative Timeline, list events chronologically with why each command/task was run and what happened.");
            reportPrompt.AppendLine("- In Conclusion, include overall assessment and analyst thoughts for this run.");
            reportPrompt.AppendLine();
            reportPrompt.AppendLine($"Original user prompt: {prompt}");
            reportPrompt.AppendLine($"Agent status: {agentResult.Status}");
            reportPrompt.AppendLine($"Agent confidence: {agentResult.ConfidenceScore}%");
            reportPrompt.AppendLine($"Oversight: {oversightSummary}");
            reportPrompt.AppendLine($"Evidence artifact counts by type: {string.Join(", ", evidenceTypes)}");
            reportPrompt.AppendLine();
            reportPrompt.AppendLine("Task summaries:");
            reportPrompt.AppendLine(string.Join('\n', taskSummaries.Take(40)));
            reportPrompt.AppendLine();
            reportPrompt.AppendLine("Finding candidates:");
            reportPrompt.AppendLine(string.Join('\n', findingCandidates.Take(80)));
            reportPrompt.AppendLine();
            reportPrompt.AppendLine("Timeline tool runs with command/output snippets:");
            reportPrompt.AppendLine(string.Join('\n', toolTimeline.Take(60)));

            cancellationToken.ThrowIfCancellationRequested();
            var responses = await _aiManager.QuickPromptAsync(reportPrompt.ToString(), _aiSettings)
                .ConfigureAwait(false);
            var report = responses.Values.FirstOrDefault();
            if (string.IsNullOrWhiteSpace(report))
                return BuildFallbackReport(agentResult, findings, oversightSummary);

            return report.Trim();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _auditLogger.Warning($"GenerateRunReportAsync failed, using fallback report: {ex.Message}", ids);
            return BuildFallbackReport(agentResult, findings, oversightSummary);
        }
    }

    // --- Helpers ---

    private static bool ShouldGenerateReport(string prompt, IReadOnlyDictionary<string, string> inputs)
    {
        if (IsReportExcluded(inputs))
            return false;
        if (IsReportForced(inputs))
            return true;
        return WantsGeneratedReport(prompt);
    }

    private static bool WantsGeneratedReport(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return false;

        return prompt.Contains("generate report", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("create report", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("build report", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("write report", StringComparison.OrdinalIgnoreCase) ||
               prompt.Contains("final report", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsReportForced(IReadOnlyDictionary<string, string> inputs)
    {
        return inputs.TryGetValue("force_generate_report", out var raw) && IsTruthy(raw);
    }

    private static bool IsReportExcluded(IReadOnlyDictionary<string, string> inputs)
    {
        return inputs.TryGetValue("exclude_generate_report", out var raw) && IsTruthy(raw);
    }

    private static bool IsTruthy(string value)
    {
        return value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("1", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("y", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ExtractCommandLine(string? inlineCommandArtifact)
    {
        if (string.IsNullOrWhiteSpace(inlineCommandArtifact))
            return null;

        foreach (var rawLine in inlineCommandArtifact.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("CMD:", StringComparison.OrdinalIgnoreCase))
                return line["CMD:".Length..].Trim();
        }

        return inlineCommandArtifact
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim())
            .FirstOrDefault(s => s.Length > 0);
    }

    private static string BuildOutputSnippet(string? commandArtifactInline, string? rawOutput, int maxChars)
    {
        var source = !string.IsNullOrWhiteSpace(rawOutput) ? rawOutput! : commandArtifactInline ?? string.Empty;
        if (string.IsNullOrWhiteSpace(source))
            return "(no output captured)";

        var sanitized = source.Replace('\r', '\n');
        if (sanitized.Length <= maxChars)
            return sanitized.Replace('\n', ' ').Trim();

        return sanitized[..maxChars].Replace('\n', ' ').Trim() + "...";
    }

    private static int ParseNonNegativeInt(string? raw)
    {
        if (!int.TryParse(raw, out var value))
            return 0;
        return Math.Max(0, value);
    }

    private static string BuildFallbackReport(
        AgentRunResult agentResult,
        IReadOnlyList<string> findings,
        string oversightSummary)
    {
        var sb = new StringBuilder();
        sb.AppendLine("## Tools And Techniques Employed");
        foreach (var task in agentResult.TaskHistory.OrderBy(t => t.StartedAt))
        {
            sb.AppendLine($"- Task `{task.TaskId}` ({task.Status}): {task.Summary.WhatAttempted}");
            foreach (var run in task.EvidenceRecord.ToolRuns)
                sb.AppendLine($"  - Tool `{run.ToolId}` ({run.Status})");
        }

        sb.AppendLine();
        sb.AppendLine("## Findings");
        if (findings.Count == 0)
        {
            sb.AppendLine("- Not observed in this run.");
        }
        else
        {
            foreach (var finding in findings.Take(80))
            {
                sb.AppendLine("- Title: Run Finding");
                sb.AppendLine($"  Description: {finding}");
                sb.AppendLine("  Evidence: Not observed in this run.");
            }
        }

        sb.AppendLine();
        sb.AppendLine("## Attack Narrative Timeline");
        foreach (var task in agentResult.TaskHistory.OrderBy(t => t.StartedAt))
        {
            sb.AppendLine($"- {task.StartedAt:HH:mm:ss} `{task.TaskId}` started; status={task.Status}; summary={task.Summary.WhySucceededOrFailed}");
        }

        sb.AppendLine();
        sb.AppendLine("## Conclusion");
        sb.AppendLine($"- Overall status: {agentResult.Status}.");
        sb.AppendLine($"- Oversight: {oversightSummary}");
        sb.AppendLine("- Analyst thoughts: This fallback report was generated without LLM synthesis.");
        return sb.ToString().TrimEnd();
    }

    private static string BuildHighLevelSummary(
        string prompt,
        AgentRunResult agentResult,
        IReadOnlyList<string> findings,
        string oversightSummary)
    {
        var lines = new List<string>
        {
            $"Request: {prompt}",
            $"Status: {agentResult.Status}",
            $"Tasks executed: {agentResult.TaskHistory.Count}",
            $"Findings: {findings.Count}",
            $"Confidence: {agentResult.ConfidenceScore}%",
            $"Oversight: {oversightSummary}"
        };
        return string.Join("\n", lines);
    }

    private static ManagerRunResult BuildFailureResult(
        string prompt,
        string reason,
        CorrelationIds ids,
        DateTimeOffset startedAt,
        AgentRunStatus status = AgentRunStatus.Failed) =>
        new(
            prompt,
            status,
            [],
            [],
            [],
            reason,
            string.Empty,
            0,
            ids,
            startedAt,
            DateTimeOffset.UtcNow);

    private static void ReportProgress(
        IProgress<ManagerProgressUpdate>? progress,
        string phase,
        string message,
        CorrelationIds ids)
    {
        progress?.Report(new ManagerProgressUpdate(DateTimeOffset.UtcNow, phase, message, ids));
    }

    private sealed record RoutingDecision(string? AgentId, string Reason);
}

/// <summary>Extension helpers for input parsing.</summary>
internal static class InputParsingExtensions
{
    public static void TryAddFromPattern(
        this Dictionary<string, string> inputs,
        string prompt,
        IReadOnlyList<string> keywords,
        string outputKey)
    {
        if (inputs.ContainsKey(outputKey))
        {
            return;
        }

        var words = prompt.Split(' ', '\t');
        for (var i = 0; i < words.Length - 1; i++)
        {
            var word = words[i].TrimEnd(':', ',');
            if (keywords.Any(k => k.Equals(word, StringComparison.OrdinalIgnoreCase)))
            {
                var value = words[i + 1].TrimEnd(',', '.');
                if (!string.IsNullOrWhiteSpace(value))
                {
                    inputs[outputKey] = value;
                    return;
                }
            }
        }
    }
}
