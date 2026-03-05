namespace RTFMv2.Agents.Models;

/// <summary>Types of evidence artifacts that tools and tasks can produce.</summary>
public enum ArtifactType
{
    RawLog,
    ParsedData,
    File,
    Screenshot,
    Cookie,
    Header,
    Html,
    Command
}

/// <summary>
/// A reference to a piece of evidence captured during tool or task execution.
/// May reference a file on disk or inline data (for small captures).
/// </summary>
public sealed record EvidenceArtifact(
    string ArtifactId,
    ArtifactType Type,
    string Description,
    string? FilePath,
    string? InlineData,
    IReadOnlyDictionary<string, string>? Metadata = null)
{
    public static EvidenceArtifact FromInlineData(ArtifactType type, string description, string data,
        IReadOnlyDictionary<string, string>? metadata = null) =>
        new(Guid.NewGuid().ToString("N"), type, description, null, data, metadata);

    public static EvidenceArtifact FromFile(ArtifactType type, string description, string filePath,
        IReadOnlyDictionary<string, string>? metadata = null) =>
        new(Guid.NewGuid().ToString("N"), type, description, filePath, null, metadata);
}
