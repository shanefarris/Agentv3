using RTFMv2.Agents.Models;

namespace RTFMv2.Agents.Abstractions;

/// <summary>
/// The AgentManager is the public-facing entry point for the RTFMv2.Agents framework.
/// It accepts a natural-language prompt, routes it to the appropriate Agent(s), aggregates
/// all outputs, maintains the global data store, writes the audit log, and streams
/// real-time progress updates to the caller.
/// </summary>
public interface IAgentManager
{
    /// <summary>
    /// Handles a user prompt end-to-end: routes → agents → tasks → tools → consolidate.
    /// Progress updates are reported via <paramref name="progress"/> throughout execution.
    /// If the prompt does not contain all required inputs for the selected agent, the
    /// <paramref name="userInputCallback"/> is invoked with a human-readable question so
    /// the caller can prompt the user interactively and return the answer.
    /// </summary>
    /// <param name="prompt">The user's natural-language instruction or request.</param>
    /// <param name="progress">Optional receiver for real-time progress events.</param>
    /// <param name="userInputCallback">
    /// Optional callback invoked when a required input is missing from the prompt.
    /// Receives the question string and must return the user's answer asynchronously.
    /// </param>
    /// <param name="cancellationToken">Cancellation support for the entire run.</param>
    /// <param name="sessionInputs">
    /// Optional structured inputs that take priority over values parsed from the prompt.
    /// Use this to pass credentials, cookies, or tool configuration from the UI session panel
    /// without embedding them in free-text. Empty or whitespace values are ignored.
    /// </param>
    /// <returns>A consolidated result including all findings, evidence, and the audit log path.</returns>
    Task<ManagerRunResult> HandlePromptAsync(
        string prompt,
        IReadOnlyDictionary<string, string>? sessionInputs = null,
        IProgress<ManagerProgressUpdate>? progress = null,
        Func<string, Task<string>>? userInputCallback = null,
        CancellationToken cancellationToken = default);
}
