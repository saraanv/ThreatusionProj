namespace ThreatusionProj.Application.DTOs.Nvd;

public class NvdBulkImportResultDto
{
    public long IngestionRunId { get; set; }
    public int EvidenceAdded { get; set; }
    public int Matched { get; set; }
    public int PagesProcessed { get; set; }
    public bool HasMoreResults { get; set; }
    public int Fetched { get; set; }
    public int Saved { get; set; }
    public int Updated { get; set; }
    public int Skipped { get; set; }
}
