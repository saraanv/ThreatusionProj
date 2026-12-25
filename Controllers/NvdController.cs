using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Common.Validation;
using ThreatusionProj.Application.Features.Nvd.Commands;
using ThreatusionProj.Application.Features.Nvd.Queries;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/nvd")]
public class NvdController : ControllerBase
{
    private readonly ISender _sender;

    public NvdController(ISender sender)
    {
        _sender = sender;
    }

    [HttpGet("config-test")]
    public async Task<IActionResult> Configuration(CancellationToken cancellationToken)
    {
        var result = await _sender.Send(new GetNvdConfigurationQuery(), cancellationToken);
        return Ok(result);
    }

    [HttpGet("test")]
    public async Task<IActionResult> Test([FromQuery] string? startDate, [FromQuery] string? endDate,
        [FromQuery] int? resultsPerPage, CancellationToken cancellationToken)
    {
        if (!NvdDateRangeValidator.TryParse(startDate, endDate, resultsPerPage,
            out var start, out var end, out var count, out var error))
            return BadRequest(new { error });
        try
        {
            var query = new GetNvdCvesQuery { StartDate = start, EndDate = end, ResultsPerPage = count };
            var result = await _sender.Send(query, cancellationToken);
            return Ok(result);
        }
        catch (HttpRequestException) { return Problem(title: "Failed to retrieve data from NVD", statusCode: 502); }
        catch (InvalidOperationException) { return Problem(title: "NVD configuration error", statusCode: 500); }
    }

    [HttpPost("import")]
    public async Task<IActionResult> Import([FromQuery] string? startDate, [FromQuery] string? endDate,
        [FromQuery] int? resultsPerPage, CancellationToken cancellationToken)
    {
        if (!NvdDateRangeValidator.TryParse(startDate, endDate, resultsPerPage,
            out var start, out var end, out var count, out var error))
            return BadRequest(new { error });
        try
        {
            var command = new ImportNvdCommand { StartDate = start, EndDate = end, ResultsPerPage = count };
            var result = await _sender.Send(command, cancellationToken);
            return Ok(result);
        }
        catch (HttpRequestException) { return Problem(title: "Failed to retrieve data from NVD", statusCode: 502); }
        catch (InvalidOperationException) { return Problem(title: "NVD configuration error", statusCode: 500); }
    }
}
