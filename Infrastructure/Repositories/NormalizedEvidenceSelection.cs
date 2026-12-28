using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

internal static class NormalizedEvidenceSelection
{
    internal static IQueryable<SourceRecord> All(ThreatFusionDbContext db, string cveId)
    {
        return db.SourceRecords.AsNoTracking().Where(s => s.ExternalRecordId == cveId ||
            (s.Vulnerability != null && s.Vulnerability.CveId == cveId));
    }

    internal static IQueryable<SourceRecord> Select(ThreatFusionDbContext db, EvidenceSelection filter)
    {
        var all = All(db, filter.CveId);
        var selected = all;
        if (filter.SourceCode != null)
            selected = selected.Where(s => s.ThreatSource.Code == filter.SourceCode);
        if (filter.SourceRecordId.HasValue)
            return selected.Where(s => s.Id == filter.SourceRecordId.Value);
        if (!filter.LatestOnly) return selected;
        return selected.Where(s => !all.Any(other => other.ThreatSourceId == s.ThreatSourceId &&
            (other.RetrievedAtUtc > s.RetrievedAtUtc ||
             (other.RetrievedAtUtc == s.RetrievedAtUtc && other.Id > s.Id))));
    }

    internal static Task<bool> KnownAsync(ThreatFusionDbContext db, EvidenceSelection filter, CancellationToken token)
    {
        if (filter.SourceRecordId.HasValue) return Select(db, filter).AnyAsync(token);
        var cve = filter.CveId;
        return All(db, cve).Select(s => 1)
            .Concat(db.Vulnerabilities.AsNoTracking().Where(v => v.CveId == cve).Select(v => 1))
            .Concat(db.CisaKevEntries.AsNoTracking().Where(v => v.CveId == cve).Select(v => 1))
            .AnyAsync(token);
    }
}
