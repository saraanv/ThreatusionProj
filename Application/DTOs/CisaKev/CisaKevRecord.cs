namespace ThreatusionProj.Application.DTOs.CisaKev;

public class CisaKevRecord
{
    public string CveId { get; set; } = string.Empty;
    public string RawJson { get; set; } = string.Empty;
    public string VendorProject { get; set; } = string.Empty;
    public string Product { get; set; } = string.Empty;
    public string VulnerabilityName { get; set; } = string.Empty;
    public DateOnly DateAdded { get; set; }
    public string ShortDescription { get; set; } = string.Empty;
    public string RequiredAction { get; set; } = string.Empty;
    public DateOnly DueDate { get; set; }
    public string KnownRansomwareCampaignUse { get; set; } = string.Empty;
    public string Cwes { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
}
