using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Services;

public class NvdSinglePageImportService
{
    private readonly INvdClient _client;
    private readonly IVulnerabilityRepository _vulnerabilities;
    private readonly ISourceRecordRepository _records;
    private readonly ICisaKevRepository _cisa;
    private readonly IThreatSourceRepository _sources;
    private readonly IIngestionRunRepository _runs;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IngestionRunTracker _tracker;
    private readonly ILogger<NvdSinglePageImportService> _logger;

    public NvdSinglePageImportService(INvdClient client, IVulnerabilityRepository vulnerabilities,
        ISourceRecordRepository records, ICisaKevRepository cisa, IThreatSourceRepository sources,
        IIngestionRunRepository runs, IUnitOfWork unitOfWork, IngestionRunTracker tracker,
        ILogger<NvdSinglePageImportService> logger)
    {
        _client = client;
        _vulnerabilities = vulnerabilities;
        _records = records;
        _cisa = cisa;
        _sources = sources;
        _runs = runs;
        _unitOfWork = unitOfWork;
        _tracker = tracker;
        _logger = logger;
    }

    public async Task<NvdImportResultDto> ImportAsync(DateOnly startDate, DateOnly endDate,
        int resultsPerPage, CancellationToken cancellationToken, string? targetCveId = null)
    {
        if (startDate > endDate || resultsPerPage < 1 || resultsPerPage > 2000)
            throw new ArgumentOutOfRangeException(nameof(resultsPerPage));

        var clock = Stopwatch.StartNew();
        var (runId, sourceId) = await _tracker.StartAsync("NVD", "National Vulnerability Database", cancellationToken);
        _logger.LogInformation("NVD single-page import started. RunId={IngestionRunId}", runId);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var page = targetCveId == null
                ? await _client.GetPageAtIndexAsync(startDate, endDate, resultsPerPage, 0, cancellationToken)
                : await _client.GetByCveIdAsync(targetCveId, cancellationToken);
            if (targetCveId != null && (page.TotalResults != page.Cves.Count || page.Cves.Count > 1 ||
                page.Cves.Any(cve => !string.Equals(cve.Id, targetCveId, StringComparison.OrdinalIgnoreCase))))
                throw new HttpRequestException("Unexpected targeted NVD response.");
            if (page.StartIndex != 0 || page.TotalResults < 0 || page.Cves.Count > resultsPerPage ||
                page.Cves.Count > page.TotalResults || (page.Cves.Count == 0 && page.TotalResults > 0))
                throw new InvalidOperationException("NVD returned inconsistent pagination metadata.");
            _logger.LogInformation("NVD single page fetched. RunId={IngestionRunId} TotalResults={TotalResults} Fetched={Fetched} ElapsedMs={ElapsedMs}",
                runId, page.TotalResults, page.Cves.Count, clock.ElapsedMilliseconds);

            var ids = page.Cves.Where(x => !string.IsNullOrWhiteSpace(x.Id))
                .Select(x => x.Id!.Trim().ToUpperInvariant()).Distinct(StringComparer.Ordinal).ToArray();
            var existing = await _vulnerabilities.GetTrackedByCveIdsAsync(ids, cancellationToken);
            var keys = await _records.GetKeysAsync(sourceId, ids, cancellationToken);
            var unmatched = await _cisa.GetUnmatchedAsync(ids, cancellationToken);
            var cisaSource = await _sources.GetByCodeAsync("CISA_KEV", cancellationToken);
            IReadOnlyList<SourceRecord> evidence = cisaSource is null ? [] :
                await _records.GetUnmatchedAsync(cisaSource.Id, ids, cancellationToken);
            var run = await _runs.GetTrackedAsync(runId, cancellationToken)
                ?? throw new InvalidOperationException("Ingestion run is unavailable.");
            _logger.LogInformation("NVD batch loaded. RunId={IngestionRunId} Existing={Existing} UnmatchedKev={UnmatchedKev} UnmatchedEvidence={UnmatchedEvidence} ElapsedMs={ElapsedMs}",
                runId, existing.Count, unmatched.Count, evidence.Count, clock.ElapsedMilliseconds);

            var result = new NvdImportResultDto { IngestionRunId = runId,
                Message = targetCveId != null && page.Cves.Count == 0 ? "No matching CVE returned." : "NVD page imported.",
                TotalResults = page.TotalResults,
                HasMoreResults = page.Cves.Count < page.TotalResults, Fetched = page.Cves.Count };

            var linkCandidates = new HashSet<string>(StringComparer.Ordinal);
            foreach (var cve in page.Cves)
            {
                if (string.IsNullOrWhiteSpace(cve.Id) || cve.RawJson.ValueKind != JsonValueKind.Object ||
                    !DateTime.TryParse(cve.Published, CultureInfo.InvariantCulture,
                        DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var published))
                {
                    result.Skipped++;
                    continue;
                }
                var cveId = cve.Id.Trim().ToUpperInvariant();
                linkCandidates.Add(cveId);
                var raw = cve.RawJson.GetRawText();
                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
                if (!keys.Add(cveId + "|" + hash))
                {
                    result.Skipped++;
                    continue;
                }
                if (!existing.TryGetValue(cveId, out var vulnerability))
                {
                    var now = DateTime.Now;
                    vulnerability = new Vulnerability { CveId = cveId,
                        RegDate = now.Date, RegTime = now.TimeOfDay };
                    _vulnerabilities.Add(vulnerability);
                    existing.Add(cveId, vulnerability);
                    result.Saved++;
                }
                else result.Updated++;

                vulnerability.Published = published;
                vulnerability.Status = cve.Status;
                vulnerability.Description = cve.Description;
                vulnerability.CvssScore = cve.CvssScore;
                vulnerability.CvssSeverity = cve.CvssSeverity;
                vulnerability.ReferenceCount = cve.ReferenceCount;
                _records.Add(new SourceRecord { ThreatSourceId = sourceId,
                    Vulnerability = vulnerability, ExternalRecordId = cveId,
                    RetrievedAtUtc = DateTimeOffset.UtcNow, PayloadJson = raw, PayloadHash = hash });
                result.EvidenceAdded++;
            }

            foreach (var entry in unmatched)
            {
                if (existing.TryGetValue(entry.CveId, out var vulnerability))
                {
                    entry.Vulnerability = vulnerability;
                    result.Matched++;
                }
            }
            foreach (var record in evidence)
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
            run.Status = IngestionRunStatus.Completed;
            run.CompletedAtUtc = DateTimeOffset.UtcNow;
            await _unitOfWork.SaveChangesAsync(cancellationToken);
            _logger.LogInformation("NVD single-page import completed. RunId={IngestionRunId} Fetched={Fetched} Saved={Saved} Updated={Updated} Skipped={Skipped} EvidenceAdded={EvidenceAdded} ElapsedMs={ElapsedMs}",
                runId, result.Fetched, result.Saved, result.Updated, result.Skipped,
                result.EvidenceAdded, clock.ElapsedMilliseconds);
            return result;
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning("NVD single-page import cancelled. RunId={IngestionRunId} ElapsedMs={ElapsedMs}",
                runId, clock.ElapsedMilliseconds);
            await _tracker.EndAsync(runId, IngestionRunStatus.Cancelled, "Import cancelled.");
            throw;
        }
        catch (Exception exception)
        {
            _logger.LogError("NVD single-page import failed. RunId={IngestionRunId} ErrorType={ErrorType} ElapsedMs={ElapsedMs}",
                runId, exception.GetType().Name, clock.ElapsedMilliseconds);
            await _tracker.EndAsync(runId, IngestionRunStatus.Failed, "Import failed. See server logs.");
            throw;
        }
    }
}
