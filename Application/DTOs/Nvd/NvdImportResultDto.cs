namespace ThreatusionProj.Application.DTOs.Nvd;

public class NvdImportResultDto
{
    public string Message { get; set; } = string.Empty;
    public int Fetched { get; set; }
    public int Saved { get; set; }
    public int Updated { get; set; }
    public int Skipped { get; set; }
}
