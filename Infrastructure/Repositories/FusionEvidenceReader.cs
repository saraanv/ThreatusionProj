using System.Data;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.Fusion;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public sealed class FusionEvidenceReader : IFusionEvidenceReader
{
    private readonly ThreatFusionDbContext _db;

    public FusionEvidenceReader(ThreatFusionDbContext db)
    {
        _db = db;
    }

    public async Task<FusionInput> ReadAsync(FusionRequest request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!_db.Database.IsRelational()) return await LoadAsync(request, token);

        return await _db.Database.CreateExecutionStrategy().ExecuteAsync(async ct =>
        {
            await using var transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
            var input = await LoadAsync(request, ct);
            await transaction.CommitAsync(ct);
            return input;
        }, token);
    }

    internal IQueryable<SourceRecord> Scope(FusionRequest request)
    {
        return _db.SourceRecords.AsNoTracking()
            .Where(x => x.ExternalRecordId == request.CveId && x.RetrievedAtUtc <= request.Cutoff &&
                (x.ThreatSource.Code == "NVD" || x.ThreatSource.Code == "EPSS" || x.ThreatSource.Code == "CISA_KEV"))
            .OrderBy(x => x.Id).Take(FusionLimits.Records + 1);
    }

    internal IQueryable<EvidenceCandidate> Payloads(FusionRequest request)
    {
        var observed = request.Mode == FusionMode.Observed;
        return Scope(request).Select(x => new EvidenceCandidate(x.Id, x.ThreatSourceId, x.ThreatSource.Code,
            x.ExternalRecordId, x.RetrievedAtUtc, x.PayloadJson, x.PayloadHash,
            observed ? x.VulnerabilityId : null,
            observed && x.Vulnerability != null ? x.Vulnerability.CveId : null,
            observed && x.ThreatSource.Code == "NVD" && _db.Vulnerabilities.Any(v =>
                v.CveId == request.CveId && (v.IsDeleted || v.DeletedAt != null))));
    }

    internal IQueryable<StoredMetric> Metrics(long[] ids)
    {
        return _db.VulnerabilityCvssMetrics.AsNoTracking().Where(x => ids.Contains(x.SourceRecordId))
            .OrderBy(x => x.Id).Take(FusionLimits.Metrics + 1)
            .Select(x => new StoredMetric(x.SourceRecordId, x.Id, new Metric(x.EvidencePath, x.Version,
                x.MetricType, x.Contributor, x.BaseScore, x.BaseSeverity, x.VectorString)));
    }

    internal IQueryable<StoredEpss> Scores(long[] ids)
    {
        return _db.VulnerabilityEpssScores.AsNoTracking().Where(x => ids.Contains(x.SourceRecordId))
            .Select(x => new StoredEpss(x.SourceRecordId, x.Id, x.CveId, x.ScoreDate, x.EpssScore, x.Percentile));
    }

    internal IQueryable<StoredSnapshot> Snapshots(long[] ids)
    {
        return _db.VulnerabilitySnapshotMetadata.AsNoTracking().Where(x => ids.Contains(x.SourceRecordId))
            .Select(x => new StoredSnapshot(x.SourceRecordId, x.Id, x.LastModifiedUtc));
    }

    private async Task<FusionInput> LoadAsync(FusionRequest request, CancellationToken token)
    {
        var sizes = await Scope(request).Select(x => x.PayloadJson.Length).ToListAsync(token);
        FusionLimits.Check(sizes);
        if (sizes.Count == 0) return new FusionInput(request, []);

        var records = await Payloads(request).ToListAsync(token);
        // PostgreSQL counts Unicode characters, .NET counts UTF-16 code units.
        FusionLimits.Check(records.Select(x => x.PayloadJson.Length));
        if (request.Mode == FusionMode.Reconstruction) return new FusionInput(request, [.. records]);

        var ids = records.Select(x => x.RecordId).ToArray();
        var rows = await Metrics(ids).ToListAsync(token);
        if (rows.Count > FusionLimits.Metrics) throw new InvalidDataException("FusionMetricLimitExceeded");
        var metrics = rows.ToLookup(x => x.RecordId);
        var scores = await Scores(ids).ToDictionaryAsync(x => x.RecordId, token);
        var snapshots = await Snapshots(ids).ToDictionaryAsync(x => x.RecordId, token);
        return new FusionInput(request, [.. records.Select(x => x with
        {
            Metrics = [.. metrics[x.RecordId]],
            Epss = scores.GetValueOrDefault(x.RecordId),
            Snapshot = snapshots.GetValueOrDefault(x.RecordId)
        })]);
    }
}
