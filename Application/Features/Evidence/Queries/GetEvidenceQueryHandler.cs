using MediatR;
using ThreatusionProj.Application.DTOs.Evidence;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Evidence.Queries;

public class GetEvidenceQueryHandler : IRequestHandler<GetEvidenceQuery, EvidenceDetailsDto?>
{
    private readonly ISourceRecordRepository _records;

    public GetEvidenceQueryHandler(ISourceRecordRepository records)
    {
        _records = records;
    }

    public async Task<EvidenceDetailsDto?> Handle(GetEvidenceQuery request, CancellationToken cancellationToken)
    {
        var record = await _records.GetAsync(request.Id, cancellationToken);
        if (record is null) return null;
        return new EvidenceDetailsDto { Id = record.Id, SourceCode = record.ThreatSource.Code,
            SourceName = record.ThreatSource.Name, ExternalRecordId = record.ExternalRecordId,
            CveId = record.Vulnerability?.CveId ?? record.ExternalRecordId,
            VulnerabilityId = record.VulnerabilityId, RetrievedAtUtc = record.RetrievedAtUtc,
            PayloadHash = record.PayloadHash, RawPayload = record.PayloadJson };
    }
}
