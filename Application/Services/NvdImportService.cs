using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ThreatusionProj.Application.DTOs.Nvd;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Entities;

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

    public NvdImportService(INvdClient client, IVulnerabilityRepository vulnerabilities,
        IThreatSourceRepository sources, ISourceRecordRepository records, ICisaKevRepository cisa,
        IUnitOfWork unitOfWork, IConfiguration configuration)
    {
        _client = client;
        _vulnerabilities = vulnerabilities;
        _sources = sources;
        _records = records;
        _cisa = cisa;
        _unitOfWork = unitOfWork;
        _configuration = configuration;
    }

    public async Task<NvdBulkImportResultDto> ImportAsync(DateOnly startDate, DateOnly endDate,
        int resultsPerPage, int maxPages, CancellationToken cancellationToken)
    {
        if (maxPages < 1) throw new ArgumentOutOfRangeException(nameof(maxPages));
        var result = new NvdBulkImportResultDto();
        var startIndex = 0;
        for (var pageNumber = 0; pageNumber < maxPages; pageNumber++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var page = await _client.GetPageAtIndexAsync(startDate, endDate,
                resultsPerPage, startIndex, cancellationToken);
            if (page.StartIndex != startIndex || page.TotalResults < 0 || page.Cves.Count > resultsPerPage)
                throw new InvalidOperationException("NVD returned inconsistent pagination metadata.");
            if (page.Cves.Count == 0)
            {
                if (startIndex < page.TotalResults)
                    throw new InvalidOperationException("NVD returned an empty page before all results were fetched.");
                break;
            }
            var batch = await ImportPageAsync(page.Cves, cancellationToken);
            result.PagesProcessed++;
            result.Fetched += batch.Fetched;
            result.Saved += batch.Saved;
            result.Updated += batch.Updated;
            result.Skipped += batch.Skipped;
            startIndex = checked(startIndex + page.Cves.Count);
            result.HasMoreResults = startIndex < page.TotalResults;
            if (!result.HasMoreResults) break;
            var delaySeconds = Math.Clamp(_configuration.GetValue("Ingestion:Nvd:InterPageDelaySeconds", 6), 0, 60);
            await Task.Delay(TimeSpan.FromSeconds(delaySeconds), cancellationToken);
        }
        return result;
    }

    private async Task<NvdImportResultDto> ImportPageAsync(IReadOnlyList<CveDetails> cves,
        CancellationToken cancellationToken)
    {
        var source = await _sources.GetByCodeAsync("NVD", cancellationToken);
        if (source is null)
        {
            source = new ThreatSource { Code = "NVD", Name = "National Vulnerability Database",
                BaseUrl = "https://nvd.nist.gov/", IsEnabled = true, CreatedAtUtc = DateTimeOffset.UtcNow };
            _sources.Add(source);
            await _unitOfWork.SaveChangesAsync(cancellationToken);
        }

        var ids = cves.Where(x => !string.IsNullOrWhiteSpace(x.Id)).Select(x => x.Id!)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var existing = await _vulnerabilities.GetTrackedByCveIdsAsync(ids, cancellationToken);
        var keys = await _records.GetKeysAsync(source.Id, ids, cancellationToken);
        var result = new NvdImportResultDto { Message = "NVD import completed.", Fetched = cves.Count };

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
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
            if (!keys.Add(cve.Id + "|" + hash))
            {
                result.Skipped++;
                continue;
            }

            if (!existing.TryGetValue(cve.Id, out var vulnerability))
            {
                var now = DateTime.Now;
                vulnerability = new Vulnerability { CveId = cve.Id, RegDate = now.Date, RegTime = now.TimeOfDay };
                _vulnerabilities.Add(vulnerability);
                existing.Add(cve.Id, vulnerability);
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
            _records.Add(new SourceRecord { ThreatSourceId = source.Id, Vulnerability = vulnerability,
                ExternalRecordId = cve.Id, RetrievedAtUtc = DateTimeOffset.UtcNow,
                PayloadJson = raw, PayloadHash = hash });
        }

        await _unitOfWork.SaveChangesAsync(cancellationToken);
        var unmatched = await _cisa.GetUnmatchedAsync(ids, cancellationToken);
        foreach (var entry in unmatched)
        {
            if (existing.TryGetValue(entry.CveId, out var vulnerability))
                entry.VulnerabilityId = vulnerability.Id;
        }
        if (unmatched.Count > 0) await _unitOfWork.SaveChangesAsync(cancellationToken);
        return result;
    }
}
