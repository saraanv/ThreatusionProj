using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Common.Exceptions;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Features.Epss.Commands;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Controllers;

[ApiController]
[LocalDevelopmentOnly]
[Route("api/epss")]
public class EpssController : ControllerBase
{
    private readonly ISender _sender;

    public EpssController(ISender sender)
    {
        _sender = sender;
    }

    [HttpPost("import")]
    [ProducesResponseType(typeof(EpssImportResultDto), 200)]
    [ProducesResponseType(typeof(ProblemDetails), 409)]
    public async Task<ActionResult<EpssImportResultDto>> Import([FromQuery] string cveId,
        [FromQuery] string? scoreDate = null, CancellationToken cancellationToken = default)
    {
        if (Request.Query["cveId"].Count != 1 || Request.Query["scoreDate"].Count > 1 ||
            (Request.Query.ContainsKey("scoreDate") && string.IsNullOrWhiteSpace(scoreDate)))
            return BadRequest(new { error = "Supply one cveId and optionally one yyyy-MM-dd scoreDate." });
        try
        {
            return await _sender.Send(new ImportEpssCommand(cveId, scoreDate), cancellationToken);
        }
        catch (EpssConflictException conflict)
        {
            return Conflict(new ProblemDetails { Status = 409, Title = conflict.Message });
        }
    }
}
