using System.Diagnostics;
using System.Text.RegularExpressions;
using MediatR;
using Microsoft.AspNetCore.Mvc;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Features.Normalized.Queries;
using ThreatusionProj.WebApi;

namespace ThreatusionProj.Controllers;

[ApiController]
[LocalDevelopmentOnly]
[ProducesResponseType(400)]
[ProducesResponseType(404)]
[ProducesResponseType(503)]
public sealed class NormalizedIntelligenceController : ControllerBase
{
    private readonly ISender _sender;
    private readonly ILogger<NormalizedIntelligenceController> _logger;

    public NormalizedIntelligenceController(ISender sender, ILogger<NormalizedIntelligenceController> logger)
    {
        _sender = sender;
        _logger = logger;
    }

    private EvidenceSelection? SelectEvidence(string cve, string? code, long? id, bool latest, int page, int size)
    {
        cve = cve.Trim().ToUpperInvariant();
        code = code?.Trim().ToUpperInvariant();
        if (!Regex.IsMatch(cve, @"^CVE-[0-9]{4}-[0-9]{4,}$") || cve.Length > 50 ||
            (code == null && Request.Query.ContainsKey("sourceCode")) ||
            (code != null && !Regex.IsMatch(code, @"^[A-Z0-9_-]{1,30}$")) ||
            (id == null && Request.Query.ContainsKey("sourceRecordId")) ||
            id <= 0 || page < 1 || size is < 1 or > 100 || (page - 1L) * size > int.MaxValue)
            return null;
        return new EvidenceSelection
        {
            CveId = cve, SourceCode = code, SourceRecordId = id,
            LatestOnly = latest, PageNumber = page, PageSize = size
        };
    }

    private async Task<IActionResult> ReadAsync<T>(IRequest<T?> query, CancellationToken token) where T : class
    {
        var clock = Stopwatch.StartNew();
        try
        {
            var result = await _sender.Send(query, token);
            return result == null ? NotFound() : Ok(result);
        }
        finally
        {
            _logger.LogInformation("Normalized read {Query} took {ElapsedMs} ms, cancelled {Cancelled}",
                query.GetType().Name, clock.ElapsedMilliseconds, token.IsCancellationRequested);
        }
    }

    [HttpGet("api/vulnerabilities/{cveId}/cvss")]
    [ProducesResponseType(typeof(NormalizedPage<CvssMetricDto>), 200)]
    public async Task<IActionResult> Cvss(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedCvssQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/weaknesses")]
    [ProducesResponseType(typeof(NormalizedPage<WeaknessDto>), 200)]
    public async Task<IActionResult> Weaknesses(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedWeaknessesQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/references")]
    [ProducesResponseType(typeof(NormalizedPage<ReferenceDto>), 200)]
    public async Task<IActionResult> References(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedReferencesQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/affected-products")]
    [ProducesResponseType(typeof(NormalizedPage<AffectedProductDto>), 200)]
    public async Task<IActionResult> AffectedProducts(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedAffectedProductsQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/configurations")]
    [ProducesResponseType(typeof(NormalizedPage<ConfigurationDto>), 200)]
    public async Task<IActionResult> Configurations(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedConfigurationsQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/tags")]
    [ProducesResponseType(typeof(NormalizedPage<CveTagDto>), 200)]
    public async Task<IActionResult> Tags(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedTagsQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/ssvc")]
    [ProducesResponseType(typeof(NormalizedPage<SsvcAssessmentDto>), 200)]
    public async Task<IActionResult> Ssvc(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedSsvcQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/snapshots")]
    [ProducesResponseType(typeof(NormalizedPage<SnapshotDto>), 200)]
    public async Task<IActionResult> Snapshots(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = false, [FromQuery] int pageNumber = 1, [FromQuery] int pageSize = 20)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, pageNumber, pageSize);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedSnapshotsQuery { Filter = filter }, token);
    }

    [HttpGet("api/vulnerabilities/{cveId}/normalized")]
    [ProducesResponseType(typeof(OverviewDto), 200)]
    public async Task<IActionResult> Overview(string cveId, CancellationToken token,
        [FromQuery] string? sourceCode = null, [FromQuery] long? sourceRecordId = null,
        [FromQuery] bool latestOnly = true)
    {
        var filter = SelectEvidence(cveId, sourceCode, sourceRecordId, latestOnly, 1, 20);
        if (filter == null) return BadRequest(new { error = "Invalid CVE, evidence selection or page." });
        return await ReadAsync(new GetNormalizedOverviewQuery { Filter = filter }, token);
    }

    [HttpGet("api/evidence/{id:long}/normalized")]
    [ProducesResponseType(typeof(DetailsDto), 200)]
    public async Task<IActionResult> Details(long id, CancellationToken token)
    {
        if (id <= 0) return BadRequest(new { error = "Evidence ID must be positive." });
        return await ReadAsync(new GetNormalizedDetailsQuery { Id = id }, token);
    }
}
