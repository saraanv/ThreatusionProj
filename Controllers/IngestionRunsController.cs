using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Features.IngestionRuns.Queries;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/ingestion-runs")]
public class IngestionRunsController : ControllerBase
{
    private readonly ISender _sender;

    public IngestionRunsController(ISender sender)
    {
        _sender = sender;
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] string? sourceCode, [FromQuery] string? status,
        [FromQuery] DateTimeOffset? fromDate, [FromQuery] DateTimeOffset? toDate,
        [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20,
        CancellationToken cancellationToken = default)
    {
        if (pageNumber < 1 || pageSize < 1 || pageSize > 100 ||
            (fromDate.HasValue && toDate.HasValue && fromDate > toDate) ||
            (sourceCode is not null && (string.IsNullOrWhiteSpace(sourceCode) || sourceCode.Length > 30)) ||
            (status is not null && !Enum.TryParse<IngestionRunStatus>(status, true, out _)))
            return BadRequest(new { error = "Invalid ingestion run filters." });
        IngestionRunStatus? parsed = status is null ? null : Enum.Parse<IngestionRunStatus>(status, true);
        var result = await _sender.Send(new ListIngestionRunsQuery { SourceCode = sourceCode?.Trim().ToUpperInvariant(),
            Status = parsed, FromDate = fromDate, ToDate = toDate,
            PageNumber = pageNumber, PageSize = pageSize }, cancellationToken);
        return Ok(result);
    }

    [HttpGet("{id:long}")]
    public async Task<IActionResult> Get(long id, CancellationToken cancellationToken)
    {
        if (id < 1) return BadRequest(new { error = "id must be positive." });
        var result = await _sender.Send(new GetIngestionRunQuery { Id = id }, cancellationToken);
        return result is null ? NotFound() : Ok(result);
    }
}
