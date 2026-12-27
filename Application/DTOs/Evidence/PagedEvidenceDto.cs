namespace ThreatusionProj.Application.DTOs.Evidence;

public class PagedEvidenceDto
{
    public int TotalCount { get; set; }
    public int PageNumber { get; set; }
    public int PageSize { get; set; }
    public IReadOnlyList<EvidenceListItemDto> Items { get; set; } = [];
}
