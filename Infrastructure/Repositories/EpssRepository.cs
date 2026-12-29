using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using ThreatusionProj.Application.Common.Exceptions;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.ExternalServices.Epss;

namespace ThreatusionProj.Infrastructure.Repositories;

public class EpssRepository : IEpssRepository
{
    private readonly IServiceScopeFactory _scopes;

    public EpssRepository(IServiceScopeFactory scopes)
    {
        _scopes = scopes;
    }

    public async Task<IngestionRun> StartAsync(CancellationToken token)
    {
        return await WithUniqueRetryAsync("IX_ThreatSources_Code", async services =>
        {
            var sources = services.GetRequiredService<IThreatSourceRepository>();
            var source = await sources.GetByCodeAsync("EPSS", token);
            if (source == null)
            {
                source = new ThreatSource
                {
                    Code = "EPSS", Name = "Exploit Prediction Scoring System",
                    BaseUrl = EpssClient.Url, CreatedAtUtc = DateTimeOffset.UtcNow
                };
                sources.Add(source);
            }
            var run = new IngestionRun
            {
                ThreatSource = source, StartedAtUtc = DateTimeOffset.UtcNow,
                Status = IngestionRunStatus.Running
            };
            services.GetRequiredService<IIngestionRunRepository>().Add(run);
            await services.GetRequiredService<IUnitOfWork>().SaveChangesAsync(token);
            return run;
        });
    }

    public async Task<EpssImportResultDto> CompleteAsync(long runId, string cveId,
        DateOnly? requestedDate, EpssObservation? observation, CancellationToken token)
    {
        var retrieved = DateTimeOffset.UtcNow;
        return await WithUniqueRetryAsync("IX_SourceRecords_ThreatSourceId_ExternalRecordId_PayloadHash",
            async services =>
            {
                var db = services.GetRequiredService<ThreatFusionDbContext>();
                var run = await db.IngestionRuns.Include(x => x.ThreatSource)
                    .SingleAsync(x => x.Id == runId, token);
                if (run.ThreatSource.Code != "EPSS" || run.Status != IngestionRunStatus.Running)
                    throw new EpssConflictException();
                if (!run.ThreatSource.IsEnabled) throw new EpssConflictException(true);

                SourceRecord? record = null;
                if (observation != null)
                {
                    if (observation.CveId != cveId ||
                        (requestedDate.HasValue && observation.ScoreDate != requestedDate))
                        throw new EpssConflictException();
                    run.FetchedCount = 1;
                    record = await StageAsync(db, run, observation, retrieved, token);
                    run.MatchedCount = record.VulnerabilityId.HasValue ? 1 : 0;
                }
                run.Status = IngestionRunStatus.Completed;
                run.CompletedAtUtc = DateTimeOffset.UtcNow;
                // EF commits the dependent graph and counters in one SaveChanges transaction.
                await services.GetRequiredService<IUnitOfWork>().SaveChangesAsync(token);
                return new EpssImportResultDto(run.Id, cveId, observation?.ScoreDate ?? requestedDate,
                    run.FetchedCount, run.AddedCount, run.UpdatedCount, run.SkippedCount,
                    run.EvidenceAddedCount, run.MatchedCount, record?.Id, observation?.EpssScore,
                    observation?.Percentile, observation == null ? "NoData" : run.Status.ToString());
            });
    }

    private static async Task<SourceRecord> StageAsync(ThreatFusionDbContext db, IngestionRun run,
        EpssObservation item, DateTimeOffset retrieved, CancellationToken token)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(item.RawJson)));
        var existing = await (from record in db.SourceRecords
            where record.ThreatSourceId == run.ThreatSourceId &&
                record.ExternalRecordId == item.CveId && record.PayloadHash == hash
            join score in db.VulnerabilityEpssScores on record.Id equals score.SourceRecordId into scores
            from score in scores.DefaultIfEmpty()
            select new { Record = record, Score = score }).AsNoTracking().SingleOrDefaultAsync(token);

        if (existing != null)
        {
            var score = existing.Score;
            if (existing.Record.PayloadJson != item.RawJson || score == null ||
                score.CveId != item.CveId || score.ScoreDate != item.ScoreDate ||
                score.EpssScore != item.EpssScore || score.Percentile != item.Percentile)
                throw new EpssConflictException();
            run.SkippedCount = 1;
            return existing.Record;
        }

        var vulnerabilityId = await db.Vulnerabilities.Where(v => v.CveId == item.CveId &&
                !v.IsDeleted && v.DeletedAt == null)
            .Select(v => (int?)v.Id).SingleOrDefaultAsync(token);
        var evidence = new SourceRecord
        {
            ExternalRecordId = item.CveId, ThreatSourceId = run.ThreatSourceId,
            VulnerabilityId = vulnerabilityId, RetrievedAtUtc = retrieved,
            PayloadJson = item.RawJson, PayloadHash = hash
        };
        db.VulnerabilityEpssScores.Add(new VulnerabilityEpssScore
        {
            SourceRecord = evidence, CveId = item.CveId, ScoreDate = item.ScoreDate,
            EpssScore = item.EpssScore, Percentile = item.Percentile
        });
        run.AddedCount = 1;
        run.EvidenceAddedCount = 1;
        return evidence;
    }

    private async Task<T> WithUniqueRetryAsync<T>(string index, Func<IServiceProvider, Task<T>> action)
    {
        for (var attempt = 0; ; attempt++)
        {
            await using var scope = _scopes.CreateAsyncScope();
            try
            {
                return await action(scope.ServiceProvider);
            }
            catch (DbUpdateException ex) when (attempt == 0 &&
                ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } pg &&
                pg.ConstraintName == index)
            {
                // Re-read the winner in a fresh scope and validate it before treating it as a replay.
            }
        }
    }

    public async Task FailAsync(long runId, int fetched, IngestionRunStatus status, string message)
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var scope = _scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var run = await services.GetRequiredService<IIngestionRunRepository>()
            .GetTrackedAsync(runId, budget.Token);
        if (run == null || run.Status != IngestionRunStatus.Running) return;
        run.Status = status;
        run.FetchedCount = fetched;
        run.CompletedAtUtc = DateTimeOffset.UtcNow;
        run.SanitizedErrorMessage = message;
        await services.GetRequiredService<IUnitOfWork>().SaveChangesAsync(budget.Token);
    }
}
