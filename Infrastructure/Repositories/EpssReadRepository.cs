using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Features.Epss.Queries;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public sealed class EpssReadRepository : IEpssReadRepository
{
    private readonly ThreatFusionDbContext _db;

    public EpssReadRepository(ThreatFusionDbContext db)
    {
        _db = db;
    }

    private IQueryable<VulnerabilityEpssScore> Observations()
    {
        return _db.VulnerabilityEpssScores.AsNoTracking()
            .Where(x => x.SourceRecord.ThreatSource.Code == "EPSS" &&
                x.CveId == x.SourceRecord.ExternalRecordId);
    }

    private static IOrderedQueryable<VulnerabilityEpssScore> NewestFirst(IQueryable<VulnerabilityEpssScore> rows)
    {
        return rows.OrderByDescending(x => x.ScoreDate)
            .ThenByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId);
    }

    private IQueryable<EpssScoreDto> Project(IQueryable<VulnerabilityEpssScore> rows,
        bool latestOnly = false, bool includeHash = false)
    {
        // Keep the latest comparison independent of date, evidence and page filters.
        var global = NewestFirst(Observations());
        return rows.Select(x => new EpssScoreDto
        {
            Id = x.Id,
            CveId = x.CveId,
            ScoreDate = x.ScoreDate,
            EpssScore = x.EpssScore,
            Percentile = x.Percentile,
            VulnerabilityId = x.SourceRecord.VulnerabilityId,
            PayloadHash = includeHash ? x.SourceRecord.PayloadHash : null,
            IsLatestObservation = latestOnly || x.SourceRecordId == global
                .Where(other => other.CveId == x.CveId)
                .Select(other => other.SourceRecordId).FirstOrDefault(),
            Evidence = new ProvenanceDto
            {
                SourceRecordId = x.SourceRecordId,
                SourceCode = x.SourceRecord.ThreatSource.Code,
                SourceName = x.SourceRecord.ThreatSource.Name,
                ExternalRecordId = x.SourceRecord.ExternalRecordId,
                RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
            }
        });
    }

    internal IQueryable<EpssScoreDto> Latest(string cveId)
    {
        return Project(NewestFirst(Observations().Where(x => x.CveId == cveId)).Take(1), latestOnly: true);
    }

    public async Task<EpssScoreDto?> GetLatestAsync(string cveId, CancellationToken token)
    {
        return await Latest(cveId).FirstOrDefaultAsync(token);
    }

    internal IQueryable<Tuple<EpssScoreDto, int>> Summary(string cveId)
    {
        var observations = Observations();
        return Latest(cveId).Select(item => new Tuple<EpssScoreDto, int>(item,
            observations.Count(x => x.CveId == item.CveId)));
    }

    public async Task<(EpssScoreDto? Latest, int Count)> GetSummaryAsync(string cveId, CancellationToken token)
    {
        var summary = await Summary(cveId).FirstOrDefaultAsync(token);
        return (summary?.Item1, summary?.Item2 ?? 0);
    }

    internal IQueryable<EpssScoreDto> Evidence(long sourceRecordId)
    {
        return Project(Observations().Where(x => x.SourceRecordId == sourceRecordId), includeHash: true);
    }

    public async Task<EpssScoreDto?> GetEvidenceAsync(long sourceRecordId, CancellationToken token)
    {
        return await Evidence(sourceRecordId).SingleOrDefaultAsync(token);
    }

    private IQueryable<VulnerabilityEpssScore> Filter(GetEpssHistoryQuery query)
    {
        var rows = Observations().Where(x => x.CveId == query.CveId);
        if (query.FromDate.HasValue) rows = rows.Where(x => x.ScoreDate >= query.FromDate.Value);
        if (query.ToDate.HasValue) rows = rows.Where(x => x.ScoreDate <= query.ToDate.Value);
        if (query.LatestPerDate)
        {
            var candidates = NewestFirst(rows);
            rows = rows.Where(x => x.SourceRecordId == candidates
                .Where(other => other.ScoreDate == x.ScoreDate)
                .Select(other => other.SourceRecordId).FirstOrDefault());
        }
        return rows;
    }

    internal IQueryable<EpssScoreDto> History(GetEpssHistoryQuery query)
    {
        var offset = checked((query.PageNumber - 1) * query.PageSize);
        return Project(NewestFirst(Filter(query)).Skip(offset).Take(query.PageSize));
    }

    public async Task<NormalizedPage<EpssScoreDto>> GetHistoryAsync(GetEpssHistoryQuery query, CancellationToken token)
    {
        var page = new NormalizedPage<EpssScoreDto>
        {
            PageNumber = query.PageNumber,
            PageSize = query.PageSize,
            TotalCount = await Filter(query).CountAsync(token)
        };
        if ((query.PageNumber - 1L) * query.PageSize < page.TotalCount)
            page.Items = await History(query).ToListAsync(token);
        return page;
    }
}
