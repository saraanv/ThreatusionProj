using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/nvd")]
public sealed class NvdController(
    IQueryHandler<GetNvdConfigurationQuery, NvdConfigurationDto> configurationHandler,
    IQueryHandler<GetNvdCvesQuery, IReadOnlyList<CveDto>> queryHandler,
    ICommandHandler<ImportNvdCommand, NvdImportResultDto> importHandler) : ControllerBase
{
    [HttpGet("config-test")]
    public async Task<ActionResult<NvdConfigurationDto>> Configuration(CancellationToken cancellationToken) =>
        Ok(await configurationHandler.Handle(new GetNvdConfigurationQuery(), cancellationToken));

    [HttpGet("test")]
    public async Task<ActionResult<IReadOnlyList<CveDto>>> Test([FromQuery] string? startDate,
        [FromQuery] string? endDate, [FromQuery] int? resultsPerPage, CancellationToken cancellationToken)
    {
        if (!TryParseRange(startDate, endDate, resultsPerPage, out var start, out var end, out var count, out var error))
            return BadRequest(new { error });
        try { return Ok(await queryHandler.Handle(new GetNvdCvesQuery(start, end, count), cancellationToken)); }
        catch (HttpRequestException) { return Problem(title: "Failed to retrieve data from NVD", statusCode: 502); }
        catch (InvalidOperationException) { return Problem(title: "NVD configuration error", statusCode: 500); }
    }

    [HttpPost("import")]
    public async Task<ActionResult<NvdImportResultDto>> Import([FromQuery] string? startDate,
        [FromQuery] string? endDate, [FromQuery] int? resultsPerPage, CancellationToken cancellationToken)
    {
        if (!TryParseRange(startDate, endDate, resultsPerPage, out var start, out var end, out var count, out var error))
            return BadRequest(new { error });
        try { return Ok(await importHandler.Handle(new ImportNvdCommand(start, end, count), cancellationToken)); }
        catch (HttpRequestException) { return Problem(title: "Failed to retrieve data from NVD", statusCode: 502); }
        catch (InvalidOperationException) { return Problem(title: "NVD configuration error", statusCode: 500); }
    }

    private static bool TryParseRange(string? startDate, string? endDate, int? resultsPerPage,
        out DateOnly start, out DateOnly end, out int count, out string error)
    {
        start = default; end = default; count = resultsPerPage ?? 10;
        if (!DateOnly.TryParseExact(startDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out start))
        { error = "startDate must use yyyy-MM-dd format."; return false; }
        if (!DateOnly.TryParseExact(endDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out end))
        { error = "endDate must use yyyy-MM-dd format."; return false; }
        if (start > end) { error = "Start date cannot be after end date."; return false; }
        if (count < 1 || count > 2000) { error = "resultsPerPage must be between 1 and 2000."; return false; }
        if (end.DayNumber - start.DayNumber > 120) { error = "The date range cannot exceed 120 days."; return false; }
        error = string.Empty; return true;
    }
}
