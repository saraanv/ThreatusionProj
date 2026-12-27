using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using ThreatusionProj.Application.DTOs.CisaKev;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Services;

public class CisaKevImportService
{
    private readonly ICisaKevClient _client;
    private readonly ICisaKevRepository _entries;
    private readonly ISourceRecordRepository _records;
    private readonly IIngestionRunRepository _runs;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IngestionRunTracker _tracker;
    private readonly IConfiguration _configuration;
    private readonly ILogger<CisaKevImportService> _logger;

    public CisaKevImportService(ICisaKevClient client, ICisaKevRepository entries,
        ISourceRecordRepository records, IIngestionRunRepository runs, IUnitOfWork unitOfWork,
        IngestionRunTracker tracker, IConfiguration configuration, ILogger<CisaKevImportService> logger)
    {
        _client = client;
        _entries = entries;
        _records = records;
        _runs = runs;
        _unitOfWork = unitOfWork;
        _tracker = tracker;
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<CisaImportResultDto> ImportAsync(int limit, CancellationToken cancellationToken)
    {
        if (limit < 1 || limit > 200) throw new ArgumentOutOfRangeException(nameof(limit));

        var clock = Stopwatch.StartNew();
        var seconds = Math.Clamp(_configuration.GetValue("Ingestion:CisaKev:OverallTimeoutSeconds", 90), 10, 600);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(seconds));
        var token = budget.Token;
        var (runId, sourceId) = await _tracker.StartAsync("CISA_KEV",
            "CISA Known Exploited Vulnerabilities", token);
        try
        {
            _logger.LogInformation("CISA download started. IngestionRunId={IngestionRunId} ElapsedMs={ElapsedMs}",
                runId, clock.ElapsedMilliseconds);
            var feed = await _client.GetFeedAsync(token);
            var selected = feed.Records.Take(limit).ToArray();
            _logger.LogInformation("CISA download parsed. IngestionRunId={IngestionRunId} CatalogVersion={CatalogVersion} TotalResults={TotalResults} Selected={Selected} ElapsedMs={ElapsedMs}",
                runId, feed.CatalogVersion, feed.Records.Count, selected.Length, clock.ElapsedMilliseconds);

            var result = new CisaImportResultDto { Message = "Selected CISA KEV records imported.",
                IngestionRunId = runId, CatalogVersion = feed.CatalogVersion,
                TotalResults = feed.Records.Count, HasMoreResults = selected.Length < feed.Records.Count,
                Fetched = selected.Length };
            var ids = selected.Select(x => x.CveId.Trim().ToUpperInvariant()).ToArray();
            var entries = await _entries.GetTrackedByCveIdsAsync(ids, token);
            var vulnerabilityIds = await _entries.GetVulnerabilityIdsAsync(ids, token);
            var evidenceKeys = await _records.GetKeysAsync(sourceId, ids, token);
            var unmatchedEvidence = await _records.GetUnmatchedAsync(sourceId, ids, token);
            var run = await _runs.GetTrackedAsync(runId, token)
                ?? throw new InvalidOperationException("Ingestion run is unavailable.");
            _logger.LogInformation("CISA database lookup completed. IngestionRunId={IngestionRunId} Existing={Existing} UnmatchedEvidence={UnmatchedEvidence} ElapsedMs={ElapsedMs}",
                runId, entries.Count, unmatchedEvidence.Count, clock.ElapsedMilliseconds);

            foreach (var record in selected)
            {
                token.ThrowIfCancellationRequested();
                var cveId = record.CveId.Trim().ToUpperInvariant();
                var vulnerabilityId = vulnerabilityIds.TryGetValue(cveId, out var id) ? id : (int?)null;
                if (vulnerabilityId.HasValue) result.MatchedWithNvd++;

                if (!entries.TryGetValue(cveId, out var entry))
                {
                    entry = new CisaKevEntry { CveId = cveId };
                    Apply(entry, record, feed.CatalogVersion, vulnerabilityId);
                    _entries.Add(entry);
                    result.Added++;
                }
                else if (HasChanges(entry, record, feed.CatalogVersion, vulnerabilityId))
                {
                    Apply(entry, record, feed.CatalogVersion, vulnerabilityId);
                    result.Updated++;
                }
                else result.Skipped++;

                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(record.RawJson)));
                if (evidenceKeys.Add(cveId + "|" + hash))
                {
                    _records.Add(new SourceRecord { ThreatSourceId = sourceId,
                        ExternalRecordId = cveId, VulnerabilityId = vulnerabilityId,
                        PayloadJson = record.RawJson, PayloadHash = hash,
                        RetrievedAtUtc = DateTimeOffset.UtcNow });
                    result.EvidenceAdded++;
                }
            }

            foreach (var evidence in unmatchedEvidence)
            {
                if (vulnerabilityIds.TryGetValue(evidence.ExternalRecordId, out var id))
                    evidence.VulnerabilityId = id;
            }

            run.FetchedCount = result.Fetched;
            run.AddedCount = result.Added;
            run.UpdatedCount = result.Updated;
            run.SkippedCount = result.Skipped;
            run.EvidenceAddedCount = result.EvidenceAdded;
            run.MatchedCount = result.MatchedWithNvd;
            run.Status = IngestionRunStatus.Completed;
            run.CompletedAtUtc = DateTimeOffset.UtcNow;
            await _unitOfWork.SaveChangesAsync(token);
            _logger.LogInformation("CISA import committed. IngestionRunId={IngestionRunId} Fetched={Fetched} Added={Added} Updated={Updated} Skipped={Skipped} EvidenceAdded={EvidenceAdded} Matched={Matched} ElapsedMs={ElapsedMs}",
                runId, result.Fetched, result.Added, result.Updated, result.Skipped,
                result.EvidenceAdded, result.MatchedWithNvd, clock.ElapsedMilliseconds);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await TryFinalizeAsync(runId, IngestionRunStatus.Cancelled, "Import cancelled.");
            throw;
        }
        catch (OperationCanceledException exception)
        {
            await TryFinalizeAsync(runId, IngestionRunStatus.Failed, "Import timed out.");
            throw new TimeoutException("CISA import exceeded its configured time limit.", exception);
        }
        catch (Exception exception)
        {
            _logger.LogError("CISA import failed. IngestionRunId={IngestionRunId} ErrorType={ErrorType} ElapsedMs={ElapsedMs}",
                runId, exception.GetType().Name, clock.ElapsedMilliseconds);
            await TryFinalizeAsync(runId, IngestionRunStatus.Failed, "Import failed. See server logs.");
            throw;
        }
    }

    private async Task TryFinalizeAsync(long runId, IngestionRunStatus status, string message)
    {
        try
        {
            await _tracker.EndBoundedAsync(runId, status, message, TimeSpan.FromSeconds(10));
        }
        catch (Exception exception)
        {
            _logger.LogError("CISA run finalization failed. IngestionRunId={IngestionRunId} ErrorType={ErrorType}",
                runId, exception.GetType().Name);
        }
    }

    private static bool HasChanges(CisaKevEntry entry, CisaKevRecord record, string catalogVersion,
        int? vulnerabilityId)
    {
        return entry.VendorProject != record.VendorProject || entry.Product != record.Product ||
            entry.VulnerabilityName != record.VulnerabilityName || entry.DateAdded != record.DateAdded ||
            entry.ShortDescription != record.ShortDescription || entry.RequiredAction != record.RequiredAction ||
            entry.DueDate != record.DueDate ||
            entry.KnownRansomwareCampaignUse != record.KnownRansomwareCampaignUse ||
            entry.Cwes != record.Cwes || entry.Notes != record.Notes ||
            entry.CatalogVersion != catalogVersion || entry.VulnerabilityId != vulnerabilityId;
    }

    private static void Apply(CisaKevEntry entry, CisaKevRecord record, string catalogVersion,
        int? vulnerabilityId)
    {
        entry.VendorProject = record.VendorProject;
        entry.Product = record.Product;
        entry.VulnerabilityName = record.VulnerabilityName;
        entry.DateAdded = record.DateAdded;
        entry.ShortDescription = record.ShortDescription;
        entry.RequiredAction = record.RequiredAction;
        entry.DueDate = record.DueDate;
        entry.KnownRansomwareCampaignUse = record.KnownRansomwareCampaignUse;
        entry.Cwes = record.Cwes;
        entry.Notes = record.Notes;
        entry.CatalogVersion = catalogVersion;
        entry.VulnerabilityId = vulnerabilityId;
        entry.RetrievedAtUtc = DateTimeOffset.UtcNow;
    }
}
