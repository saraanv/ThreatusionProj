using MediatR;
using ThreatusionProj.Application.DTOs.IngestionRuns;
using ThreatusionProj.Application.Interfaces.Repositories;

namespace ThreatusionProj.Application.Features.IngestionRuns.Queries;

public class ListIngestionRunsQueryHandler : IRequestHandler<ListIngestionRunsQuery, PagedIngestionRunsDto>
{
    private readonly IIngestionRunRepository _repository;

    public ListIngestionRunsQueryHandler(IIngestionRunRepository repository)
    {
        _repository = repository;
    }

    public async Task<PagedIngestionRunsDto> Handle(ListIngestionRunsQuery request, CancellationToken cancellationToken)
    {
        var (items, count) = await _repository.ListAsync(request.SourceCode, request.Status,
            request.FromDate, request.ToDate, request.PageNumber, request.PageSize, cancellationToken);
        return new PagedIngestionRunsDto { TotalCount = count, PageNumber = request.PageNumber,
            PageSize = request.PageSize, Items = items.Select(IngestionRunDto.FromEntity).ToArray() };
    }
}
