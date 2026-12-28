using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.Features.Normalization.Commands;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Controllers;

[ApiController]
[Route("api/normalization")]
[LocalDevelopmentOnly]
public sealed class NormalizationController : ControllerBase
{
    private readonly ISender _sender;

    public NormalizationController(ISender sender)
    {
        _sender = sender;
    }

    [HttpPost("evidence/{sourceRecordId:long}")]
    [ProducesResponseType(typeof(NormalizationResultDto), 200)]
    [ProducesResponseType(400)]
    [ProducesResponseType(404)]
    [ProducesResponseType(typeof(NormalizationResultDto), 409)]
    [ProducesResponseType(typeof(NormalizationResultDto), 422)]
    [ProducesResponseType(typeof(NormalizationResultDto), 503)]
    public async Task<IActionResult> Normalize(long sourceRecordId, CancellationToken cancellationToken)
    {
        if (sourceRecordId <= 0) return BadRequest(new { error = "sourceRecordId must be positive." });
        var result = await _sender.Send(new NormalizeEvidenceCommand(sourceRecordId), cancellationToken);
        if (result == null) return NotFound();
        return result.Status switch
        {
            NormalizationStatus.Conflict or NormalizationStatus.DigestCollision => Conflict(result),
            NormalizationStatus.UnsupportedProvider => UnprocessableEntity(result),
            NormalizationStatus.Failed when result.InvalidEvidence => UnprocessableEntity(result),
            NormalizationStatus.Failed => StatusCode(503, result),
            _ => Ok(result)
        };
    }

    [HttpPost("backfill")]
    [ProducesResponseType(typeof(BackfillResultDto), 200)]
    [ProducesResponseType(400)]
    public async Task<IActionResult> Backfill(CancellationToken cancellationToken,
        [FromQuery] string? sourceCode = null, [FromQuery] long afterSourceRecordId = 0, [FromQuery] int limit = 1)
    {
        if (afterSourceRecordId < 0 || limit is < 1 or > 50 || sourceCode?.Trim().Length is 0 or > 30)
            return BadRequest(new { error = "Use a nonnegative cursor, limit 1–50 and a provider code up to 30 characters." });
        var command = new BackfillNormalizationCommand(sourceCode, afterSourceRecordId, limit);
        return Ok(await _sender.Send(command, cancellationToken));
    }
}
