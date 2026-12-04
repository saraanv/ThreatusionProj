using System.Globalization;
using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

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
        var cveDetails = await _nvdClient.GetCveDetailsAsync(
            startDate,
            endDate,
            resultsPerPage);

        var existingIds = await _dbContext.Vulnerabilities
            .Select(v => v.CveId)
            .ToListAsync();

        var existingIdsSet = existingIds.ToHashSet(
            StringComparer.OrdinalIgnoreCase);

        var fetched = cveDetails.Count;
        var saved = 0;

        foreach (var cve in cveDetails)
        {
            if (string.IsNullOrWhiteSpace(cve.Id) ||
                existingIdsSet.Contains(cve.Id))
            {
                continue;
            }

            if (!DateTime.TryParse(
                    cve.Published,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind,
                    out var publishedDate))
            {
                continue;
            }

            var now = DateTime.Now;

            var vulnerability = new Vulnerability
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
            
            existingIdsSet.Add(cve.Id);
        }

        saved = _dbContext.ChangeTracker
            .Entries<Vulnerability>()
            .Count(e => e.State == EntityState.Added);

        await _dbContext.SaveChangesAsync();

        return (fetched, saved, fetched - saved);
    }
    
    private async Task<ThreatSource> GetOrCreateNvdSourceAsync()
    {
        var source = await _dbContext.ThreatSources
            .SingleOrDefaultAsync(x => x.Code == "NVD");

        if (source is not null)
        {
            return source;
        }

        var now = DateTimeOffset.UtcNow;

        source = new ThreatSource
        {
            Code = "NVD",
            Name = "National Vulnerability Database",
            BaseUrl = "https://nvd.nist.gov/",
            IsEnabled = true,
            CreatedAtUtc = now
        };

        _dbContext.ThreatSources.Add(source);
        await _dbContext.SaveChangesAsync();

        return source;
    }
}
