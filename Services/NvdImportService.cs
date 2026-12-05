
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Models;

namespace ThreatusionProj.Services;

public class NvdImportService
{
    private readonly NvdClient _nvdClient;
    private readonly ThreatFusionDbContext _dbContext;

    public NvdImportService(
        NvdClient nvdClient,
        ThreatFusionDbContext dbContext)
    {
        _nvdClient = nvdClient;
        _dbContext = dbContext;
    }

    public async Task<(int Fetched, int Saved, int Skipped)>
        ImportCvesAsync(
            DateOnly startDate,
            DateOnly endDate,
            int resultsPerPage)
    {
        // دریافت CVEها با یک درخواست به NVD
        var cveDetails = await _nvdClient.GetCveDetailsAsync(
            startDate,
            endDate,
            resultsPerPage);

        // اطمینان از وجود منبع NVD در دیتابیس
        var source = await GetOrCreateNvdSourceAsync();

        // دریافت آسیب‌پذیری‌های موجود
        var existingVulnerabilities =
            await _dbContext.Vulnerabilities
                .ToDictionaryAsync(
                    v => v.CveId,
                    StringComparer.OrdinalIgnoreCase);

        // دریافت کلید رکوردهای خامی که قبلاً ذخیره شده‌اند
        var existingRecordKeys =
            (await _dbContext.SourceRecords
                .Where(x => x.ThreatSourceId == source.Id)
                .Select(x => new
                {
                    x.ExternalRecordId,
                    x.PayloadHash
                })
                .ToListAsync())
            .Select(x =>
                $"{x.ExternalRecordId}|{x.PayloadHash}")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var fetched = cveDetails.Count;
        var saved = 0;
        var skipped = 0;

        foreach (var cve in cveDetails)
        {
            // بررسی شناسه و JSON خام
            if (string.IsNullOrWhiteSpace(cve.Id) ||
                cve.RawJson.ValueKind != JsonValueKind.Object)
            {
                skipped++;
                continue;
            }

            // پیدا کردن یا ایجاد آسیب‌پذیری
            if (!existingVulnerabilities.TryGetValue(
                    cve.Id, out var vulnerability))
            {
                if (!DateTime.TryParse(
                        cve.Published,
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.RoundtripKind,
                        out var publishedDate))
                {
                    skipped++;
                    continue;
                }

                var now = DateTime.Now;

                vulnerability = new Vulnerability
                {
                    CveId = cve.Id,
                    Published = publishedDate,
                    Status = cve.Status,
                    Description = cve.Description,
                    CvssScore = cve.CvssScore,
                    CvssSeverity = cve.CvssSeverity,
                    ReferenceCount = cve.ReferenceCount,
                    RegDate = now.Date,
                    RegTime = now.TimeOfDay,
                    IsDeleted = false,
                    DeletedAt = null
                };

                _dbContext.Vulnerabilities.Add(vulnerability);

                existingVulnerabilities.Add(
                    cve.Id, vulnerability);

                saved++;
            }

            // تبدیل JSON خام همان پاسخ NVD به متن
            var rawJson = cve.RawJson.GetRawText();

            // محاسبه SHA-256 برای تشخیص نسخه‌های تکراری
            var payloadHash = Convert.ToHexString(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(rawJson)));

            var recordKey = $"{cve.Id}|{payloadHash}";

            // اگر همین نسخه قبلاً ذخیره شده، ردش کن
            if (!existingRecordKeys.Add(recordKey))
            {
                skipped++;
                continue;
            }

            // ذخیره شواهد خام در SourceRecords
            _dbContext.SourceRecords.Add(new SourceRecord
            {
                ThreatSourceId = source.Id,
                Vulnerability = vulnerability,
                ExternalRecordId = cve.Id,
                RetrievedAtUtc = DateTimeOffset.UtcNow,
                PayloadJson = rawJson,
                PayloadHash = payloadHash
            });
        }

        await _dbContext.SaveChangesAsync();

        return (fetched, saved, skipped);
    }

    private async Task<ThreatSource> GetOrCreateNvdSourceAsync()
    {
        var source = await _dbContext.ThreatSources
            .SingleOrDefaultAsync(x => x.Code == "NVD");

        if (source is not null)
        {
            return source;
        }

        source = new ThreatSource
        {
            Code = "NVD",
            Name = "National Vulnerability Database",
            BaseUrl = "https://nvd.nist.gov/",
            IsEnabled = true,
            CreatedAtUtc = DateTimeOffset.UtcNow
        };

        _dbContext.ThreatSources.Add(source);

        await _dbContext.SaveChangesAsync();

        return source;
    }
}
