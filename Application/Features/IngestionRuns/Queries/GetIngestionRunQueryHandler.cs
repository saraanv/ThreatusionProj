using MediatR;
using ThreatusionProj.Application.DTOs.IngestionRuns;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.IngestionRuns.Queries;

public class GetIngestionRunQueryHandler : IRequestHandler<GetIngestionRunQuery, IngestionRunDto?>
{
    private readonly IIngestionRunRepository _repository;

    public GetIngestionRunQueryHandler(IIngestionRunRepository repository)
    {
        _repository = repository;
    }

    public async Task<IngestionRunDto?> Handle(GetIngestionRunQuery request, CancellationToken cancellationToken)
    {
        var run = await _repository.GetAsync(request.Id, cancellationToken);
        return run is null ? null : IngestionRunDto.FromEntity(run);
    }
}
