using System.Text.RegularExpressions;
using MediatR;
using ThreatusionProj.Application.DTOs.Intelligence;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Features.Evidence.Queries;
using ThreatusionProj.Application.Features.Intelligence.Queries;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/vulnerabilities/{cveId}")]
public class IntelligenceController : ControllerBase
{
    private readonly ISender _sender;

    public IntelligenceController(ISender sender)
    {
        _sender = sender;
    }

    [HttpGet("intelligence")]
    [ProducesResponseType(typeof(VulnerabilityIntelligenceDto), 200)]
    [ProducesResponseType(400)]
    [ProducesResponseType(404)]
    public async Task<IActionResult> GetIntelligence(string cveId, CancellationToken cancellationToken)
    {
        var normalized = cveId.Trim().ToUpperInvariant();
        if (!Regex.IsMatch(normalized, @"^CVE-[0-9]{4}-[0-9]{4,}$"))
            return BadRequest(new { error = "Invalid CVE identifier." });
        var result = await _sender.Send(new GetVulnerabilityIntelligenceQuery { CveId = normalized }, cancellationToken);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpGet("evidence")]
    public async Task<IActionResult> ListEvidence(string cveId, [FromQuery] string? sourceCode,
        [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20,
        CancellationToken cancellationToken = default)
    {
        var normalized = cveId.Trim().ToUpperInvariant();
        if (!Regex.IsMatch(normalized, @"^CVE-[0-9]{4}-[0-9]{4,}$") || pageNumber < 1 ||
            pageSize < 1 || pageSize > 100 ||
            (sourceCode is not null && (string.IsNullOrWhiteSpace(sourceCode) || sourceCode.Length > 30)))
            return BadRequest(new { error = "Invalid evidence request." });
        var known = await _sender.Send(new GetVulnerabilityIntelligenceQuery { CveId = normalized }, cancellationToken);
        if (known is null) return NotFound();
        var result = await _sender.Send(new ListEvidenceQuery { CveId = normalized,
            SourceCode = sourceCode?.Trim().ToUpperInvariant(), PageNumber = pageNumber,
            PageSize = pageSize }, cancellationToken);
        return Ok(result);
    }
}
