namespace ThreatusionProj.Application.DTOs.CisaKev;

public class CisaImportResultDto
{
    public long IngestionRunId { get; set; }
    public int EvidenceAdded { get; set; }
    public int Skipped { get; set; }
    public string Message { get; set; } = string.Empty;
    public string CatalogVersion { get; set; } = string.Empty;
    public int TotalResults { get; set; }
    public bool HasMoreResults { get; set; }
    public int Fetched { get; set; }
    public int Added { get; set; }
    public int Updated { get; set; }
    public int MatchedWithNvd { get; set; }
}
