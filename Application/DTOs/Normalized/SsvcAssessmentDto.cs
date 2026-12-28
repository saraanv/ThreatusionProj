namespace ThreatusionProj.Application.DTOs.Normalized;

public class SsvcAssessmentDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? Contributor { get; set; }
    public string? AssessmentVersion { get; set; }
    public DateTimeOffset? AssessedAtUtc { get; set; }
    public string? Role { get; set; }
    public string? Exploitation { get; set; }
    public string? Automatable { get; set; }
    public string? TechnicalImpact { get; set; }
    public ProvenanceDto Evidence { get; set; } = null!;
}
