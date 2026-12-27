using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Features.Evidence.Queries;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/evidence")]
public class EvidenceController : ControllerBase
{
    private readonly ISender _sender;

    public EvidenceController(ISender sender)
    {
        _sender = sender;
    }

    [HttpGet("{id:long}")]
    public async Task<IActionResult> Get(long id, CancellationToken cancellationToken)
    {
        if (id < 1) return BadRequest(new { error = "id must be positive." });
        var result = await _sender.Send(new GetEvidenceQuery { Id = id }, cancellationToken);
        return result is null ? NotFound() : Ok(result);
    }
}
