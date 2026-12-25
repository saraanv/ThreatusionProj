namespace ThreatusionProj.Application.DTOs.CisaKev;

public class CisaKevFeed
{
    public string CatalogVersion { get; set; } = string.Empty;
    public IReadOnlyList<CisaKevRecord> Records { get; set; } = [];
}
