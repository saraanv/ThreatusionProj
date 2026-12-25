using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/vulnerabilities")]
public sealed class VulnerabilitiesController(
    IQueryHandler<GetVulnerabilityQuery, VulnerabilityDto?> getHandler,
    IQueryHandler<ListVulnerabilitiesQuery, PagedVulnerabilitiesDto> listHandler) : ControllerBase
{
    [HttpGet("{cveId}")]
    public async Task<ActionResult<VulnerabilityDto>> Get(string cveId, CancellationToken cancellationToken)
    {
        var result = await getHandler.Handle(new GetVulnerabilityQuery(cveId), cancellationToken);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpGet]
    public async Task<ActionResult<PagedVulnerabilitiesDto>> List([FromQuery] int page = 1,
        [FromQuery] int pageSize = 50, CancellationToken cancellationToken = default)
    {
        if (page < 1 || pageSize < 1 || pageSize > 200)
            return BadRequest(new { error = "page must be positive and pageSize must be between 1 and 200." });
        return Ok(await listHandler.Handle(new ListVulnerabilitiesQuery(page, pageSize), cancellationToken));
    }
}
