namespace ThreatusionProj.Application.DTOs.Vulnerabilities;

public class PagedVulnerabilitiesDto
{
    public IReadOnlyList<VulnerabilityDto> Items { get; set; } = [];
    public int Page { get; set; }
    public int PageSize { get; set; }
    public int TotalCount { get; set; }
}
