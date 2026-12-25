namespace ThreatusionProj.Application.DTOs.Nvd;

public class CveDto
{
    public string? Id { get; set; }
    public string? Published { get; set; }
    public string? Status { get; set; }
    public string? Description { get; set; }
    public IReadOnlyList<string> References { get; set; } = [];
    public int ReferenceCount { get; set; }
    public double? CvssScore { get; set; }
    public string? CvssSeverity { get; set; }
}
