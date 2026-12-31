using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Common.Validation;
using ThreatusionProj.Application.Common.Exceptions;
using ThreatusionProj.Application.Features.Nvd.Commands;
using ThreatusionProj.Application.Features.Nvd.Queries;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/nvd")]
public class NvdController : ControllerBase
{
    private readonly ISender _sender;
    private readonly IConfiguration _configuration;
    private readonly ILogger<NvdController> _logger;

    public NvdController(ISender sender, IConfiguration configuration, ILogger<NvdController> logger)
    {
        _sender = sender;
        _configuration = configuration;
        _logger = logger;
    }

    /// <summary>
    /// مقدار کلید در Configuration را بررسی می‌کند.
    /// </summary>
    /// <param name="cancellationToken"></param>
    /// <returns></returns>
    [HttpGet("config-test")]
    public async Task<IActionResult> Configuration(CancellationToken cancellationToken)
    {
        var result = await _sender.Send(new GetNvdConfigurationQuery(), cancellationToken);
        return Ok(result);
    }

    /// <summary>
    /// مشخص می‌کند کاربر می‌خواهد یک CVE مشخص دریافت کند یا آسیب‌پذیری‌های یک بازه زمانی را
    /// </summary>
    /// <param name="cveId"></param>
    /// <param name="startDate"></param>
    /// <param name="endDate"></param>
    /// <param name="resultsPerPage"></param>
    /// <param name="target"></param>
    /// <param name="start"></param>
    /// <param name="end"></param>
    /// <param name="count"></param>
    /// <param name="error"></param>
    /// <returns></returns>
    private bool TryParseSelection(string? cveId, string? startDate, string? endDate, int? resultsPerPage,
        out string? target, out DateOnly start, out DateOnly end, out int count, out string error)
    {
        target = cveId?.Trim().ToUpperInvariant();
        if (!Request.Query.ContainsKey("cveId"))
            return NvdDateRangeValidator.TryParse(startDate, endDate, resultsPerPage,
                out start, out end, out count, out error);

        start = end = default;
        count = 1;
        error = "Provide one valid cveId without dates, pagination or other filters.";
        return Request.Query.Count == 1 && Request.Query["cveId"].Count == 1 &&
            target != null && CveIdValidator.IsValid(target);
    }

    /// <summary>
    /// دریافت اطلاعات واقعی از NVD و نمایش آن‌ها، بدون اجرای فرایند ذخیره‌سازی در دیتابیس
    /// </summary>
    /// <param name="startDate"></param>
    /// <param name="endDate"></param>
    /// <param name="resultsPerPage"></param>
    /// <param name="cveId"></param>
    /// <param name="cancellationToken"></param>
    /// <returns></returns>
    [HttpGet("test")]
    public async Task<IActionResult> Test([FromQuery] string? startDate, [FromQuery] string? endDate,
        [FromQuery] int? resultsPerPage, [FromQuery] string? cveId, CancellationToken cancellationToken)
    {
        if (!TryParseSelection(cveId, startDate, endDate, resultsPerPage,
            out var target, out var start, out var end, out var count, out var error))
            return BadRequest(new { error });
        try
        {
            var query = new GetNvdCvesQuery { CveId = target, StartDate = start, EndDate = end, ResultsPerPage = count };
            var result = await _sender.Send(query, cancellationToken);
            return Ok(result);
        }
        catch (HttpRequestException) { return Problem(title: "Failed to retrieve data from NVD", statusCode: 502); }
    }

    /// <summary>
    /// اطلاعات را وارد سیستم می‌کند
    /// </summary>
    /// <param name="startDate"></param>
    /// <param name="endDate"></param>
    /// <param name="resultsPerPage"></param>
    /// <param name="cveId"></param>
    /// <param name="cancellationToken"></param>
    /// <returns></returns>
    [HttpPost("import")]
    public async Task<IActionResult> Import(
        [FromQuery] string? startDate,
        [FromQuery] string? endDate,
        [FromQuery] int? resultsPerPage,
        [FromQuery] string? cveId,
        CancellationToken cancellationToken)
    {
        if (!TryParseSelection(cveId, startDate, endDate, resultsPerPage,
            out var target, out var start, out var end, out var count, out var error))
        {
            return BadRequest(new { error });
        }

        var command = new ImportNvdCommand
        {
            CveId = target,
            StartDate = start,
            EndDate = end,
            ResultsPerPage = count
        };

        var result = await _sender.Send(
            command,
            cancellationToken);

        return Ok(result);
    }

    [HttpPost("import/bulk")]
    public async Task<IActionResult> ImportBulk([FromQuery] string? startDate, [FromQuery] string? endDate,
        [FromQuery] int? resultsPerPage, [FromQuery] int? maxPages, CancellationToken cancellationToken)
    {
        if (!NvdDateRangeValidator.TryParse(startDate, endDate, resultsPerPage,
            out var start, out var end, out var count, out var error))
            return BadRequest(new { error });
        var configuredMaximum = Math.Max(1, _configuration.GetValue("Ingestion:Nvd:MaximumPages", 1000));
        var requestedMaximum = maxPages ?? 10;
        if (requestedMaximum < 1 || requestedMaximum > configuredMaximum)
            return BadRequest(new { error = $"maxPages must be between 1 and {configuredMaximum}." });
        try
        {
            var command = new ImportNvdBulkCommand { StartDate = start, EndDate = end,
                ResultsPerPage = count, MaxPages = requestedMaximum };
            var result = await _sender.Send(command, cancellationToken);
            return Ok(result);
        }
        catch (HttpRequestException) { return Problem(title: "Failed to retrieve data from NVD", statusCode: 502); }
    }
}
