namespace ThreatusionProj.Application.DTOs.Normalized;

public class NormalizedCountsDto
{
    public int CvssMetric { get; set; }
    public int Weakness { get; set; }
    public int Reference { get; set; }
    public int ReferenceTag { get; set; }
    public int Configuration { get; set; }
    public int ConfigurationNode { get; set; }
    public int CpeMatch { get; set; }
    public int AffectedProduct { get; set; }
    public int AffectedVersion { get; set; }
    public int AffectedVersionChange { get; set; }
    public int SnapshotMetadata { get; set; }
    public int CveTag { get; set; }
    public int SsvcAssessment { get; set; }
}
