namespace ThreatusionProj.Application.DTOs.IngestionRuns;

public class PagedIngestionRunsDto
{
    public int TotalCount { get; set; }
    public int PageNumber { get; set; }
    public int PageSize { get; set; }
    public IReadOnlyList<IngestionRunDto> Items { get; set; } = [];
}
