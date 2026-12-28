namespace ThreatusionProj.Application.DTOs.Normalized;

public class CpeMatchDto
{
    public long Id { get; set; }
    public string EvidencePath { get; set; } = null!;
    public string Criteria { get; set; } = null!;
    public string? MatchCriteriaId { get; set; }
    public bool? Vulnerable { get; set; }
    public string? VersionStartIncluding { get; set; }
    public string? VersionStartExcluding { get; set; }
    public string? VersionEndIncluding { get; set; }
    public string? VersionEndExcluding { get; set; }
    public string? Part { get; set; }
    public string? Vendor { get; set; }
    public string? Product { get; set; }
    public string? Version { get; set; }
    public string? Update { get; set; }
    public string? Edition { get; set; }
    public string? Language { get; set; }
    public string? TargetSoftware { get; set; }
    public string? TargetHardware { get; set; }
    public string? SoftwareEdition { get; set; }
    public string? Other { get; set; }
}
