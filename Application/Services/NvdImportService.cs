using System.Globalization;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Entities;
using ThreatusionProj.Data;

namespace ThreatusionProj.Application.Services;

public class NvdImportService : INvdImportService
{
    private readonly INvdClient _client;
    private readonly IVulnerabilityRepository _vulnerabilities;
    private readonly IThreatSourceRepository _sources;
    private readonly ISourceRecordRepository _records;
    private readonly ICisaKevRepository _cisa;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IConfiguration _configuration;
    private readonly IngestionRunTracker _tracker;
    private readonly IIngestionRunRepository _runs;
    private readonly ThreatFusionDbContext _context;
    private readonly ILogger<NvdImportService> _logger;

    public NvdImportService(INvdClient client, IVulnerabilityRepository vulnerabilities,
        IThreatSourceRepository sources, ISourceRecordRepository records, ICisaKevRepository cisa,
        IUnitOfWork unitOfWork, IConfiguration configuration, IngestionRunTracker tracker,
        IIngestionRunRepository runs, ThreatFusionDbContext context, ILogger<NvdImportService> logger)
    {
        _client = client;
        _vulnerabilities = vulnerabilities;
        _sources = sources;
        _records = records;
        _cisa = cisa;
        _unitOfWork = unitOfWork;
        _configuration = configuration;
        _tracker = tracker;
        _runs = runs;
        _context = context;
        _logger = logger;
    }

    public async Task<NvdBulkImportResultDto> ImportAsync(DateOnly startDate, DateOnly endDate,
        int resultsPerPage, int maxPages, CancellationToken cancellationToken, bool requireExhaustion = false)
    {
        if (maxPages < 1) throw new ArgumentOutOfRangeException(nameof(maxPages));
        var result = new NvdBulkImportResultDto();
        var (runId, sourceId) = await _tracker.StartAsync("NVD", "National Vulnerability Database", cancellationToken);
        result.IngestionRunId = runId;
        var startIndex = 0;
        var seenCveIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stopwatch = Stopwatch.StartNew();
        try
        {
        var cisaSource = await _sources.GetByCodeAsync("CISA_KEV", cancellationToken);
        var run = await _runs.GetTrackedAsync(runId, cancellationToken)
            ?? throw new InvalidOperationException("Ingestion run is unavailable.");
        for (var pageNumber = 0; pageNumber < maxPages; pageNumber++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var page = await _client.GetPageAtIndexAsync(startDate, endDate,
                resultsPerPage, startIndex, cancellationToken);
            if (page.StartIndex != startIndex || page.TotalResults < startIndex ||
                page.Cves.Count > resultsPerPage || page.Cves.Count > page.TotalResults - startIndex)
                throw new InvalidOperationException("NVD returned inconsistent pagination metadata.");
            if (page.Cves.Count == 0)
            {
                if (startIndex < page.TotalResults)
                    throw new InvalidOperationException("NVD returned an empty page before all results were fetched.");
                break;
            }
            foreach (var cve in page.Cves)
            {
                if (!string.IsNullOrWhiteSpace(cve.Id) && !seenCveIds.Add(cve.Id.Trim()))
                    throw new InvalidOperationException("NVD returned a repeated CVE across pages.");
            }
            var batch = await ImportPageAsync(page.Cves, sourceId, cisaSource?.Id, run, cancellationToken);
            result.PagesProcessed++;
            result.Fetched += batch.Fetched;
            result.Saved += batch.Saved;
            result.Updated += batch.Updated;
            result.Skipped += batch.Skipped;
            result.EvidenceAdded += batch.EvidenceAdded;
            result.Matched += batch.Matched;
            _logger.LogInformation("NVD import progress: RunId={IngestionRunId} Page={Page} StartIndex={StartIndex} TotalResults={TotalResults} Fetched={Fetched} Saved={Saved} Skipped={Skipped} ElapsedMs={ElapsedMs}",
                runId, pageNumber + 1, startIndex, page.TotalResults, result.Fetched, result.Saved,
                result.Skipped, stopwatch.ElapsedMilliseconds);
            _context.ChangeTracker.Clear();
            startIndex = checked(startIndex + page.Cves.Count);
            result.HasMoreResults = startIndex < page.TotalResults;
            if (!result.HasMoreResults || pageNumber + 1 == maxPages) break;
            _context.IngestionRuns.Attach(run);
            var delaySeconds = Math.Clamp(_configuration.GetValue("Ingestion:Nvd:InterPageDelaySeconds", 6), 0, 60);
            await Task.Delay(TimeSpan.FromSeconds(delaySeconds), cancellationToken);
        }
        if (requireExhaustion && result.HasMoreResults)
            throw new InvalidOperationException("NVD import reached the configured page limit before completion.");
        await _tracker.EndAsync(runId, IngestionRunStatus.Completed, null);
        return result;
        }
        catch (OperationCanceledException)
        {
            await _tracker.EndAsync(runId, IngestionRunStatus.Cancelled, "Import cancelled.");
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "NVD import failed. RunId={RunId}, " +
                "StartIndex={StartIndex}, " +
                "ResultsPerPage={ResultsPerPage}",
                runId,
                startIndex,
                resultsPerPage);

            await _tracker.EndAsync(
                runId,
                IngestionRunStatus.Failed,
                "Import failed. See server logs.");

            throw;
        }
    }

    private async Task<NvdImportResultDto> ImportPageAsync(IReadOnlyList<CveDetails> cves,
        int sourceId, int? cisaSourceId, IngestionRun run, CancellationToken cancellationToken)
    {
        var ids = cves.Where(x => !string.IsNullOrWhiteSpace(x.Id)).Select(x => x.Id!.Trim().ToUpperInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var existing = await _vulnerabilities.GetTrackedByCveIdsAsync(ids, cancellationToken);
        var keys = await _records.GetKeysAsync(sourceId, ids, cancellationToken);
        var result = new NvdImportResultDto { Message = "NVD import completed.", Fetched = cves.Count };

        var linkCandidates = new HashSet<string>(StringComparer.Ordinal);
        foreach (var cve in cves)
        {
            if (string.IsNullOrWhiteSpace(cve.Id) || cve.RawJson.ValueKind != JsonValueKind.Object ||
                !DateTime.TryParse(cve.Published, CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var published))
            {
                result.Skipped++;
                continue;
            }

            var raw = cve.RawJson.GetRawText();
            var cveId = cve.Id.Trim().ToUpperInvariant();
            linkCandidates.Add(cveId);
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
            if (!keys.Add(cveId + "|" + hash))
            {
                result.Skipped++;
                continue;
            }

            if (!existing.TryGetValue(cveId, out var vulnerability))
            {
                var now = DateTime.Now;
                vulnerability = new Vulnerability { CveId = cveId, RegDate = now.Date, RegTime = now.TimeOfDay };
                _vulnerabilities.Add(vulnerability);
                existing.Add(cveId, vulnerability);
                result.Saved++;
            }
            else
            {
                result.Updated++;
            }

            vulnerability.Published = published;
            vulnerability.Status = cve.Status;
            vulnerability.Description = cve.Description;
            vulnerability.CvssScore = cve.CvssScore;
            vulnerability.CvssSeverity = cve.CvssSeverity;
            vulnerability.ReferenceCount = cve.ReferenceCount;
            _records.Add(new SourceRecord { ThreatSourceId = sourceId, Vulnerability = vulnerability,
                ExternalRecordId = cveId, RetrievedAtUtc = DateTimeOffset.UtcNow,
                PayloadJson = raw, PayloadHash = hash });
            result.EvidenceAdded++;
        }

        var unmatched = await _cisa.GetUnmatchedAsync(ids, cancellationToken);
        foreach (var entry in unmatched)
        {
            if (existing.TryGetValue(entry.CveId, out var vulnerability))
            {
                entry.Vulnerability = vulnerability;
                result.Matched++;
            }
        }
        IReadOnlyList<SourceRecord> evidence = cisaSourceId is null ? [] :
            await _records.GetUnmatchedAsync(cisaSourceId.Value, ids, cancellationToken);
        foreach (var record  in evidence)
        {
            if (existing.TryGetValue(record.ExternalRecordId, out var vulnerability))
                record.Vulnerability = vulnerability;
        }
        await _records.StageEpssLinksAsync(existing.Where(pair => linkCandidates.Contains(pair.Key))
            .ToDictionary(pair => pair.Key, pair => pair.Value), cancellationToken);
        run.FetchedCount += result.Fetched;
        run.AddedCount += result.Saved;
        run.UpdatedCount += result.Updated;
        run.SkippedCount += result.Skipped;
        run.EvidenceAddedCount += result.EvidenceAdded;
        run.MatchedCount += result.Matched;
        await _unitOfWork.SaveChangesAsync(cancellationToken);
        return result;
    }
}
