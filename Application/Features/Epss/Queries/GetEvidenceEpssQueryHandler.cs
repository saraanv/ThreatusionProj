using MediatR;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.Epss.Queries;

public sealed class GetEvidenceEpssQueryHandler : IRequestHandler<GetEvidenceEpssQuery, EpssScoreDto?>
{
    private readonly IEpssReadRepository _repository;

    public GetEvidenceEpssQueryHandler(IEpssReadRepository repository)
    {
        _repository = repository;
    }

    public async Task<EpssScoreDto?> Handle(GetEvidenceEpssQuery request, CancellationToken cancellationToken)
    {
        return await _repository.GetEvidenceAsync(request.SourceRecordId, cancellationToken);
    }
}
