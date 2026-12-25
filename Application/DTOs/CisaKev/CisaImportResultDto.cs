namespace ThreatusionProj.Application.DTOs.CisaKev;

public class CisaImportResultDto
{
    public string Message { get; set; } = string.Empty;
    public string CatalogVersion { get; set; } = string.Empty;
    public int Fetched { get; set; }
    public int Added { get; set; }
    public int Updated { get; set; }
    public int MatchedWithNvd { get; set; }
}
