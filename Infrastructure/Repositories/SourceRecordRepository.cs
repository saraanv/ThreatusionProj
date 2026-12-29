using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public class SourceRecordRepository : ISourceRecordRepository
{
    private readonly ThreatFusionDbContext _context;
    private readonly ILogger<SourceRecordRepository>? _logger;

    public SourceRecordRepository(ThreatFusionDbContext context, ILogger<SourceRecordRepository>? logger = null)
    {
        _context = context;
        _logger = logger;
    }

    internal sealed record EpssCandidate(long Id, string ExternalRecordId, int? VulnerabilityId, bool Mismatch);

    internal IQueryable<EpssCandidate> EpssCandidates(string[] ids)
    {
        return _context.SourceRecords.AsNoTracking()
            .Where(r => r.ThreatSource.Code == "EPSS" && ids.Contains(r.ExternalRecordId))
            .Select(r => new EpssCandidate(r.Id, r.ExternalRecordId, r.VulnerabilityId,
                _context.VulnerabilityEpssScores.Any(s =>
                    s.SourceRecordId == r.Id && s.CveId != r.ExternalRecordId)));
    }

    public async Task StageEpssLinksAsync(IReadOnlyDictionary<string, Vulnerability> vulnerabilities,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var ids = vulnerabilities.Values.Where(v => !v.IsDeleted && v.DeletedAt == null &&
            EpssObservation.ValidCve(v.CveId)).Select(v => v.CveId).ToArray();
        if (ids.Length == 0) return;

        var candidates = await EpssCandidates(ids).ToListAsync(token);
        if (candidates.Count == 0) return;
        var tracked = _context.SourceRecords.Local.Where(r => r.Id > 0).ToDictionary(r => r.Id);
        foreach (var candidate in candidates)
        {
            token.ThrowIfCancellationRequested();
            var target = vulnerabilities[candidate.ExternalRecordId];
            tracked.TryGetValue(candidate.Id, out var record);
            var linked = candidate.VulnerabilityId ?? record?.VulnerabilityId;
            if (candidate.Mismatch || (linked.HasValue && linked != target.Id))
            {
                _logger?.LogWarning("Preserved conflicting EPSS evidence {SourceRecordId} during NVD import",
                    candidate.Id);
                continue;
            }
            if (linked.HasValue) continue;

            // Attach only the key. Relationship fixup supplies the generated NVD key at page save.
            if (record == null)
            {
                record = new SourceRecord { Id = candidate.Id };
                _context.SourceRecords.Attach(record);
            }
            record.Vulnerability = target;
        }
    }

    public async Task<HashSet<string>> GetKeysAsync(int sourceId, IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken)
    {
        var records = await _context.SourceRecords.AsNoTracking()
            .Where(x => x.ThreatSourceId == sourceId && cveIds.Contains(x.ExternalRecordId))
            .Select(x => new { x.ExternalRecordId, x.PayloadHash }).ToListAsync(cancellationToken);

        return records.Select(x => x.ExternalRecordId + "|" + x.PayloadHash)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public async Task<IReadOnlyList<SourceRecord>> GetNormalizationPageAsync(string? code, long after, int take,
        CancellationToken token)
    {
        var query = _context.SourceRecords.AsNoTracking().Where(x => x.Id > after);
        if (code != null) query = query.Where(x => x.ThreatSource.Code == code);
        return await query.Include(x => x.ThreatSource).OrderBy(x => x.Id).Take(take).ToListAsync(token);
    }

    public void Add(SourceRecord record)
    {
        _context.SourceRecords.Add(record);
    }

    public async Task<SourceRecord?> GetAsync(long id, CancellationToken cancellationToken)
    {
        return await _context.SourceRecords.AsNoTracking().Include(x => x.ThreatSource)
            .Include(x => x.Vulnerability).SingleOrDefaultAsync(x => x.Id == id, cancellationToken);
    }

    public async Task<(IReadOnlyList<SourceRecord> Items, int TotalCount)> ListAsync(string cveId,
        string? sourceCode, int pageNumber, int pageSize, CancellationToken cancellationToken)
    {
        var query = _context.SourceRecords.AsNoTracking().Include(x => x.ThreatSource)
            .Where(x => x.ExternalRecordId == cveId || (x.Vulnerability != null && x.Vulnerability.CveId == cveId));
        if (sourceCode is not null) query = query.Where(x => x.ThreatSource.Code == sourceCode);
        var count = await query.CountAsync(cancellationToken);
        var items = await query.OrderByDescending(x => x.RetrievedAtUtc).ThenByDescending(x => x.Id)
            .Skip((pageNumber - 1) * pageSize).Take(pageSize).ToListAsync(cancellationToken);
        return (items, count);
    }

    public async Task<(int Count, DateTimeOffset? Latest, IReadOnlyList<string> Sources)> GetSummaryAsync(
        string cveId, CancellationToken cancellationToken)
    {
        var query = _context.SourceRecords.AsNoTracking().Where(x => x.ExternalRecordId == cveId ||
            (x.Vulnerability != null && x.Vulnerability.CveId == cveId));
        var count = await query.CountAsync(cancellationToken);
        var latest = await query.MaxAsync(x => (DateTimeOffset?)x.RetrievedAtUtc, cancellationToken);
        var sources = await query.Select(x => x.ThreatSource.Code).Distinct().ToListAsync(cancellationToken);
        return (count, latest, sources);
    }

    public async Task<HashSet<long>> GetLatestIdsAsync(string cveId, CancellationToken cancellationToken)
    {
        var records = await _context.SourceRecords.AsNoTracking()
            .Where(x => x.ExternalRecordId == cveId || (x.Vulnerability != null && x.Vulnerability.CveId == cveId))
            .Select(x => new { x.Id, x.ThreatSourceId, x.ExternalRecordId, x.RetrievedAtUtc })
            .ToListAsync(cancellationToken);
        return records.GroupBy(x => new { x.ThreatSourceId, x.ExternalRecordId })
            .Select(x => x.OrderByDescending(y => y.RetrievedAtUtc).ThenByDescending(y => y.Id).First().Id)
            .ToHashSet();
    }

    public async Task<IReadOnlyList<SourceRecord>> GetUnmatchedAsync(int sourceId, IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken)
    {
        return await _context.SourceRecords.Where(x => x.ThreatSourceId == sourceId &&
            x.VulnerabilityId == null && cveIds.Contains(x.ExternalRecordId)).ToListAsync(cancellationToken);
    }
}
