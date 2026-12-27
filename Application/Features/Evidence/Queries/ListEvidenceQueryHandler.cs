using MediatR;
using ThreatusionProj.Application.DTOs.Evidence;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Evidence.Queries;

public class ListEvidenceQueryHandler : IRequestHandler<ListEvidenceQuery, PagedEvidenceDto>
{
    private readonly ISourceRecordRepository _records;

    public ListEvidenceQueryHandler(ISourceRecordRepository records)
    {
        _records = records;
    }

    public async Task<PagedEvidenceDto> Handle(ListEvidenceQuery request, CancellationToken cancellationToken)
    {
        var (items, count) = await _records.ListAsync(request.CveId, request.SourceCode,
            request.PageNumber, request.PageSize, cancellationToken);
        var latest = await _records.GetLatestIdsAsync(request.CveId, cancellationToken);
        return new PagedEvidenceDto { TotalCount = count, PageNumber = request.PageNumber,
            PageSize = request.PageSize, Items = items.Select(x => new EvidenceListItemDto {
                Id = x.Id, CveId = request.CveId, SourceCode = x.ThreatSource.Code,
                SourceName = x.ThreatSource.Name, ExternalRecordId = x.ExternalRecordId,
                RetrievedAtUtc = x.RetrievedAtUtc, PayloadHash = x.PayloadHash,
                LinkedToNvdVulnerability = x.VulnerabilityId.HasValue,
                IsLatestVersion = latest.Contains(x.Id) }).ToArray() };
    }
}
