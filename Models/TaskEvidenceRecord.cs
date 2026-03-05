namespace RTFMv2.Agents.Models;

/// <summary>
/// A complete audit record of what a Task did during its execution.
/// Maintained by TaskBase and included in the TaskRunResult.
/// </summary>
public sealed class TaskEvidenceRecord
{
    private readonly List<ToolRunResult> _toolRuns = [];
    private readonly List<string> _keyFacts = [];
    private readonly List<EvidenceArtifact> _artifacts = [];
    private readonly List<string> _decisionTrail = [];

    /// <summary>Ordered list of tool run results.</summary>
    public IReadOnlyList<ToolRunResult> ToolRuns => _toolRuns;

    /// <summary>Key extracted facts and findings.</summary>
    public IReadOnlyList<string> KeyFacts => _keyFacts;

    /// <summary>All artifacts produced across tool runs.</summary>
    public IReadOnlyList<EvidenceArtifact> Artifacts => _artifacts;

    /// <summary>Decision trail: why tools were selected, retried, or abandoned.</summary>
    public IReadOnlyList<string> DecisionTrail => _decisionTrail;

    public void AddToolRun(ToolRunResult result)
    {
        _toolRuns.Add(result);
        _artifacts.AddRange(result.Evidence);
    }

    public void AddFact(string fact) => _keyFacts.Add(fact);

    public void AddDecision(string decision) => _decisionTrail.Add(decision);
}
