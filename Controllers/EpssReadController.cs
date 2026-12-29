using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Features.Epss.Queries;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Controllers;

[ApiController]
[LocalDevelopmentOnly]
[ProducesResponseType(400)]
[ProducesResponseType(503)]
public sealed class EpssReadController : ControllerBase
{
    private readonly ISender _sender;

    public EpssReadController(ISender sender)
    {
        _sender = sender;
    }

    [HttpGet("api/vulnerabilities/{cveId}/epss")]
    [ProducesResponseType(typeof(EpssScoreDto), 200)]
    [ProducesResponseType(404)]
    public async Task<IActionResult> Latest(string cveId, CancellationToken token)
    {
        var cve = cveId.Trim().ToUpperInvariant();
        if (!EpssObservation.ValidCve(cve)) return BadRequest(new { error = "Invalid CVE identifier." });
        var result = await _sender.Send(new GetLatestEpssScoreQuery { CveId = cve }, token);
        return result == null ? NotFound() : Ok(result);
    }

    private bool ReadDate(string key, string? value, out DateOnly? date)
    {
        date = null;
        if (!Request.Query.ContainsKey(key)) return true;
        if (!EpssObservation.TryDate(value, out var parsed)) return false;
        date = parsed;
        return true;
    }

    [HttpGet("api/vulnerabilities/{cveId}/epss/history")]
    [ProducesResponseType(typeof(NormalizedPage<EpssScoreDto>), 200)]
    public async Task<IActionResult> History(string cveId, [FromQuery] string? fromDate,
        [FromQuery] string? toDate, [FromQuery] bool latestPerDate = false,
        [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20, CancellationToken token = default)
    {
        var cve = cveId.Trim().ToUpperInvariant();
        if (!EpssObservation.ValidCve(cve) || pageNumber < 1 || pageSize is < 1 or > 100 ||
            (pageNumber - 1L) * pageSize > int.MaxValue ||
            Request.Query.Any(pair => pair.Value.Count > 1) ||
            !ReadDate(nameof(fromDate), fromDate, out var from) ||
            !ReadDate(nameof(toDate), toDate, out var to) || from > to)
            return BadRequest(new { error = "Invalid EPSS history request." });

        return Ok(await _sender.Send(new GetEpssHistoryQuery
        {
            CveId = cve, FromDate = from, ToDate = to, LatestPerDate = latestPerDate,
            PageNumber = pageNumber, PageSize = pageSize
        }, token));
    }

    [HttpGet("api/evidence/{id}/epss")]
    [ProducesResponseType(typeof(EpssScoreDto), 200)]
    [ProducesResponseType(404)]
    public async Task<IActionResult> Evidence(long id, CancellationToken token)
    {
        if (id < 1) return BadRequest(new { error = "id must be positive." });
        var result = await _sender.Send(new GetEvidenceEpssQuery { SourceRecordId = id }, token);
        return result == null ? NotFound() : Ok(result);
    }
}
