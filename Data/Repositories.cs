using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application;
using ThreatusionProj.Entities;
using ThreatusionProj.Models;

namespace ThreatusionProj.Data;

public sealed class VulnerabilityRepository(ThreatFusionDbContext db) : IVulnerabilityRepository
{
    public async Task<VulnerabilityDto?> GetByCveIdAsync(string cveId, CancellationToken cancellationToken) =>
        await db.Vulnerabilities.AsNoTracking().Where(x => x.CveId == cveId)
            .Select(x => new VulnerabilityDto(x.CveId, x.Published, x.Status, x.Description,
                x.CvssScore, x.CvssSeverity, x.ReferenceCount,
                db.CisaKevEntries.Any(k => k.CveId == x.CveId)))
            .SingleOrDefaultAsync(cancellationToken);

    public async Task<PagedVulnerabilitiesDto> ListAsync(int page, int pageSize, CancellationToken cancellationToken)
    {
        var query = db.Vulnerabilities.AsNoTracking();
        var total = await query.CountAsync(cancellationToken);
        var items = await query.OrderBy(x => x.CveId).Skip((page - 1) * pageSize).Take(pageSize)
            .Select(x => new VulnerabilityDto(x.CveId, x.Published, x.Status, x.Description,
                x.CvssScore, x.CvssSeverity, x.ReferenceCount,
                db.CisaKevEntries.Any(k => k.CveId == x.CveId)))
            .ToListAsync(cancellationToken);
        return new PagedVulnerabilitiesDto(items, page, pageSize, total);
    }

    public async Task<Dictionary<string, Vulnerability>> GetTrackedByCveIdsAsync(IReadOnlyCollection<string> cveIds, CancellationToken cancellationToken) =>
        await db.Vulnerabilities.Where(x => cveIds.Contains(x.CveId))
            .ToDictionaryAsync(x => x.CveId, StringComparer.OrdinalIgnoreCase, cancellationToken);
}

public sealed class NvdImportRepository(ThreatFusionDbContext db, IVulnerabilityRepository vulnerabilities) : INvdImportRepository
{
    public async Task<NvdImportResultDto> ImportAsync(IReadOnlyList<CveDetails> cves, CancellationToken cancellationToken)
    {
        var source = await db.ThreatSources.SingleOrDefaultAsync(x => x.Code == "NVD", cancellationToken);
        if (source is null)
        {
            source = new ThreatSource { Code = "NVD", Name = "National Vulnerability Database",
                BaseUrl = "https://nvd.nist.gov/", IsEnabled = true, CreatedAtUtc = DateTimeOffset.UtcNow };
            db.ThreatSources.Add(source);
            await db.SaveChangesAsync(cancellationToken);
        }
        var ids = cves.Where(x => !string.IsNullOrWhiteSpace(x.Id)).Select(x => x.Id!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var existing = await vulnerabilities.GetTrackedByCveIdsAsync(ids, cancellationToken);
        var hashes = (await db.SourceRecords.AsNoTracking()
            .Where(x => x.ThreatSourceId == source.Id && ids.Contains(x.ExternalRecordId))
            .Select(x => new { x.ExternalRecordId, x.PayloadHash }).ToListAsync(cancellationToken))
            .Select(x => x.ExternalRecordId + "|" + x.PayloadHash).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var saved = 0;
        var updated = 0;
        var skipped = 0;
        foreach (var cve in cves)
        {
            if (string.IsNullOrWhiteSpace(cve.Id) || cve.RawJson.ValueKind != System.Text.Json.JsonValueKind.Object ||
                !DateTime.TryParse(cve.Published, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var published))
            { skipped++; continue; }
            var raw = cve.RawJson.GetRawText();
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
            if (!hashes.Add(cve.Id + "|" + hash)) { skipped++; continue; }
            if (!existing.TryGetValue(cve.Id, out var vulnerability))
            {
                var now = DateTime.Now;
                vulnerability = new Vulnerability { CveId = cve.Id, RegDate = now.Date, RegTime = now.TimeOfDay };
                db.Vulnerabilities.Add(vulnerability);
                existing.Add(cve.Id, vulnerability);
                saved++;
            }
            else updated++;
            vulnerability.Published = published;
            vulnerability.Status = cve.Status;
            vulnerability.Description = cve.Description;
            vulnerability.CvssScore = cve.CvssScore;
            vulnerability.CvssSeverity = cve.CvssSeverity;
            vulnerability.ReferenceCount = cve.ReferenceCount;
            db.SourceRecords.Add(new SourceRecord { ThreatSourceId = source.Id, Vulnerability = vulnerability,
                ExternalRecordId = cve.Id, RetrievedAtUtc = DateTimeOffset.UtcNow, PayloadJson = raw, PayloadHash = hash });
        }
        await db.SaveChangesAsync(cancellationToken);
        var unmatchedKev = await db.CisaKevEntries
            .Where(x => x.VulnerabilityId == null && ids.Contains(x.CveId))
            .ToListAsync(cancellationToken);
        foreach (var entry in unmatchedKev)
        {
            if (existing.TryGetValue(entry.CveId, out var vulnerability))
                entry.VulnerabilityId = vulnerability.Id;
        }
        if (unmatchedKev.Count > 0) await db.SaveChangesAsync(cancellationToken);
        return new NvdImportResultDto("NVD import completed.", cves.Count, saved, updated, skipped);
    }
}

public sealed class CisaKevRepository(ThreatFusionDbContext db) : ICisaKevRepository
{
    public async Task<CisaImportResultDto> ImportAsync(string version, IReadOnlyList<CisaKevRecord> records, CancellationToken cancellationToken)
    {
        var ids = records.Select(x => x.CveId).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var entries = await db.CisaKevEntries.Where(x => ids.Contains(x.CveId))
            .ToDictionaryAsync(x => x.CveId, StringComparer.OrdinalIgnoreCase, cancellationToken);
        var vulnerabilityIds = await db.Vulnerabilities.AsNoTracking().Where(x => ids.Contains(x.CveId))
            .ToDictionaryAsync(x => x.CveId, x => x.Id, StringComparer.OrdinalIgnoreCase, cancellationToken);
        var added = 0; var updated = 0; var matched = 0;
        foreach (var record in records)
        {
            if (!entries.TryGetValue(record.CveId, out var entry))
            {
                entry = new CisaKevEntry { CveId = record.CveId };
                db.CisaKevEntries.Add(entry);
                entries.Add(record.CveId, entry);
                added++;
            }
            else updated++;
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
            entry.CatalogVersion = version;
            entry.RetrievedAtUtc = DateTimeOffset.UtcNow;
            entry.VulnerabilityId = vulnerabilityIds.TryGetValue(record.CveId, out var id) ? id : null;
            if (entry.VulnerabilityId.HasValue) matched++;
        }
        await db.SaveChangesAsync(cancellationToken);
        return new CisaImportResultDto("CISA KEV import completed.", version, records.Count, added, updated, matched);
    }
}

public static class RepositoryRegistration
{
    public static IServiceCollection AddRepositories(this IServiceCollection services) => services
        .AddScoped<IVulnerabilityRepository, VulnerabilityRepository>()
        .AddScoped<INvdImportRepository, NvdImportRepository>()
        .AddScoped<ICisaKevRepository, CisaKevRepository>();
}
