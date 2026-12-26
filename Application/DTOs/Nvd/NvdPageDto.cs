namespace ThreatusionProj.Application.DTOs.Nvd;

public class NvdPageDto
{
    public int StartIndex { get; set; }
    public int TotalResults { get; set; }
    public IReadOnlyList<CveDetails> Cves { get; set; } = [];
}
