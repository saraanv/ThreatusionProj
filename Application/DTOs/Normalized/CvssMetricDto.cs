namespace ThreatusionProj.Application.DTOs.Normalized;

public class CvssMetricDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string? Contributor { get; set; }
    public string? Version { get; set; }
    public string? MetricType { get; set; }
    public string? VectorString { get; set; }
    public decimal? BaseScore { get; set; }
    public string? BaseSeverity { get; set; }
    public decimal? ExploitabilityScore { get; set; }
    public decimal? ImpactScore { get; set; }
    public string? AttackVector { get; set; }
    public string? AttackComplexity { get; set; }
    public string? PrivilegesRequired { get; set; }
    public string? UserInteraction { get; set; }
    public string? Scope { get; set; }
    public string? ConfidentialityImpact { get; set; }
    public string? IntegrityImpact { get; set; }
    public string? AvailabilityImpact { get; set; }
    public string? AccessVector { get; set; }
    public string? AccessComplexity { get; set; }
    public string? Authentication { get; set; }
    public string? AttackRequirements { get; set; }
    public string? VulnerableSystemConfidentialityImpact { get; set; }
    public string? VulnerableSystemIntegrityImpact { get; set; }
    public string? VulnerableSystemAvailabilityImpact { get; set; }
    public string? SubsequentSystemConfidentialityImpact { get; set; }
    public string? SubsequentSystemIntegrityImpact { get; set; }
    public string? SubsequentSystemAvailabilityImpact { get; set; }
    public string? SupplementalMetrics { get; set; }
    public ProvenanceDto Evidence { get; set; } = null!;
}
