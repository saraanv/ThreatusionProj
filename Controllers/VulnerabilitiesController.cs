using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Features.Vulnerabilities.Queries;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/vulnerabilities")]
public class VulnerabilitiesController : ControllerBase
{
    private readonly ISender _sender;

    public VulnerabilitiesController(ISender sender)
    {
        _sender = sender;
    }

    [HttpGet("{cveId}")]
    public async Task<IActionResult> Get(string cveId, CancellationToken cancellationToken)
    {
        var query = new GetVulnerabilityQuery { CveId = cveId };
        var result = await _sender.Send(query, cancellationToken);
        if (result is null) return NotFound();
        return Ok(result);
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] int page = 1,
        [FromQuery] int pageSize = 50, CancellationToken cancellationToken = default)
    {
        if (page < 1 || pageSize < 1 || pageSize > 200)
            return BadRequest(new { error = "page must be positive and pageSize must be between 1 and 200." });
        var query = new ListVulnerabilitiesQuery { Page = page, PageSize = pageSize };
        var result = await _sender.Send(query, cancellationToken);
        return Ok(result);
    }
}
