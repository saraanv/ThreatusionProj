using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Repositories;

public sealed class NormalizedIntelligenceRepository : INormalizedIntelligenceRepository
{
    private readonly ThreatFusionDbContext _db;

    public NormalizedIntelligenceRepository(ThreatFusionDbContext db)
    {
        _db = db;
    }

    private async Task<NormalizedPage<T>?> PageAsync<T>(IQueryable<T> query, EvidenceSelection filter,
        CancellationToken token)
    {
        var total = await query.CountAsync(token);
        if (total == 0 && !await NormalizedEvidenceSelection.KnownAsync(_db, filter, token)) return null;
        var page = new NormalizedPage<T>
        {
            TotalCount = total, PageNumber = filter.PageNumber, PageSize = filter.PageSize
        };
        var offset = checked((filter.PageNumber - 1) * filter.PageSize);
        if (offset < total)
            page.Items = await query.Skip(offset).Take(filter.PageSize).ToListAsync(token);
        return page;
    }

    public async Task<NormalizedPage<CvssMetricDto>?> GetCvssAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(Cvss(selected), filter, token);
        return page;
    }

    public async Task<NormalizedPage<WeaknessDto>?> GetWeaknessesAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(Weaknesses(selected), filter, token);
        return page;
    }

    public async Task<NormalizedPage<ReferenceDto>?> GetReferencesAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(References(selected), filter, token);
        return page;
    }

    public async Task<NormalizedPage<AffectedProductDto>?> GetAffectedProductsAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(AffectedProducts(selected), filter, token);
        return page;
    }

    public async Task<NormalizedPage<ConfigurationDto>?> GetConfigurationsAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(Configurations(selected), filter, token);
        if (page != null) AssembleTrees(page.Items);
        return page;
    }

    public async Task<NormalizedPage<CveTagDto>?> GetTagsAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(Tags(selected), filter, token);
        return page;
    }

    public async Task<NormalizedPage<SsvcAssessmentDto>?> GetSsvcAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(Ssvc(selected), filter, token);
        return page;
    }

    public async Task<NormalizedPage<SnapshotDto>?> GetSnapshotsAsync(EvidenceSelection filter, CancellationToken token)
    {
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var page = await PageAsync(Snapshots(selected, NormalizedEvidenceSelection.All(_db, filter.CveId)), filter, token);
        if (page != null) foreach (var item in page.Items) item.HasNormalizedRows = AnyRows(item.Counts);
        return page;
    }

    private static void AssembleTrees(List<ConfigurationDto> groups)
    {
        foreach (var group in groups)
        {
            var nodes = group.Nodes.ToDictionary(n => n.Id);
            group.Nodes = [];
            foreach (var node in nodes.Values)
            {
                if (node.ParentNodeId is long parent) nodes[parent].Children.Add(node);
                else group.Nodes.Add(node);
            }
            // Never silently omit a disconnected cycle or serialize an unbounded graph.
            var queue = new Queue<(ConfigurationNodeDto Node, int Depth)>(group.Nodes.Select(n => (n, 1)));
            var visited = 0;
            while (queue.TryDequeue(out var item))
            {
                if (item.Depth > 25) throw new InvalidOperationException("Configuration exceeds response depth.");
                visited++;
                foreach (var child in item.Node.Children) queue.Enqueue((child, item.Depth + 1));
            }
            if (visited != nodes.Count) throw new InvalidOperationException("Invalid configuration hierarchy.");
        }
    }

    internal IQueryable<CvssMetricDto> Cvss(IQueryable<SourceRecord> selected)
    {
        var ids = selected.Select(r => r.Id);
        return _db.Set<VulnerabilityCvssMetric>().AsNoTracking()
            .Where(x => ids.Contains(x.SourceRecordId))
            .OrderByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId).ThenBy(x => x.Id)
            .Select(x => new CvssMetricDto
            {
                Id = x.Id,
                EvidencePath = x.EvidencePath,
                Contributor = x.Contributor,
                Version = x.Version,
                MetricType = x.MetricType,
                VectorString = x.VectorString,
                BaseScore = x.BaseScore,
                BaseSeverity = x.BaseSeverity,
                ExploitabilityScore = x.ExploitabilityScore,
                ImpactScore = x.ImpactScore,
                AttackVector = x.AttackVector,
                AttackComplexity = x.AttackComplexity,
                PrivilegesRequired = x.PrivilegesRequired,
                UserInteraction = x.UserInteraction,
                Scope = x.Scope,
                ConfidentialityImpact = x.ConfidentialityImpact,
                IntegrityImpact = x.IntegrityImpact,
                AvailabilityImpact = x.AvailabilityImpact,
                AccessVector = x.AccessVector,
                AccessComplexity = x.AccessComplexity,
                Authentication = x.Authentication,
                AttackRequirements = x.AttackRequirements,
                VulnerableSystemConfidentialityImpact = x.VulnerableSystemConfidentialityImpact,
                VulnerableSystemIntegrityImpact = x.VulnerableSystemIntegrityImpact,
                VulnerableSystemAvailabilityImpact = x.VulnerableSystemAvailabilityImpact,
                SubsequentSystemConfidentialityImpact = x.SubsequentSystemConfidentialityImpact,
                SubsequentSystemIntegrityImpact = x.SubsequentSystemIntegrityImpact,
                SubsequentSystemAvailabilityImpact = x.SubsequentSystemAvailabilityImpact,
                SupplementalMetrics = x.SupplementalMetrics,
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.SourceRecord.Id,
                    SourceCode = x.SourceRecord.ThreatSource.Code,
                    SourceName = x.SourceRecord.ThreatSource.Name,
                    ExternalRecordId = x.SourceRecord.ExternalRecordId,
                    RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
                }
            });
    }

    internal IQueryable<WeaknessDto> Weaknesses(IQueryable<SourceRecord> selected)
    {
        var ids = selected.Select(r => r.Id);
        return _db.Set<VulnerabilityWeakness>().AsNoTracking()
            .Where(x => ids.Contains(x.SourceRecordId))
            .OrderByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId).ThenBy(x => x.Id)
            .Select(x => new WeaknessDto
            {
                Id = x.Id,
                EvidencePath = x.EvidencePath,
                Contributor = x.Contributor,
                MetricType = x.MetricType,
                Language = x.Language,
                OriginalValue = x.OriginalValue,
                CweId = x.CweId,
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.SourceRecord.Id,
                    SourceCode = x.SourceRecord.ThreatSource.Code,
                    SourceName = x.SourceRecord.ThreatSource.Name,
                    ExternalRecordId = x.SourceRecord.ExternalRecordId,
                    RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
                }
            });
    }

    internal IQueryable<ReferenceDto> References(IQueryable<SourceRecord> selected)
    {
        var ids = selected.Select(r => r.Id);
        return _db.Set<VulnerabilityReference>().AsNoTracking()
            .Where(x => ids.Contains(x.SourceRecordId))
            .OrderByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId).ThenBy(x => x.Id)
            .Select(x => new ReferenceDto
            {
                Id = x.Id,
                Url = x.Url,
                Contributor = x.Contributor,
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.SourceRecord.Id,
                    SourceCode = x.SourceRecord.ThreatSource.Code,
                    SourceName = x.SourceRecord.ThreatSource.Name,
                    ExternalRecordId = x.SourceRecord.ExternalRecordId,
                    RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
                },
                Tags = _db.Set<VulnerabilityReferenceTag>().AsNoTracking()
                    .Where(y => y.ReferenceId == x.Id).OrderBy(y => y.Id)
                    .Select(y => new ReferenceTagDto
                    {
                        Id = y.Id,
                        Tag = y.Tag
                    }).ToList()
            });
    }

    internal IQueryable<AffectedProductDto> AffectedProducts(IQueryable<SourceRecord> selected)
    {
        var ids = selected.Select(r => r.Id);
        return _db.Set<VulnerabilityAffectedProduct>().AsNoTracking()
            .Where(x => ids.Contains(x.SourceRecordId))
            .OrderByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId).ThenBy(x => x.Id)
            .Select(x => new AffectedProductDto
            {
                Id = x.Id,
                EvidencePath = x.EvidencePath,
                Contributor = x.Contributor,
                Vendor = x.Vendor,
                Product = x.Product,
                PackageName = x.PackageName,
                CollectionUrl = x.CollectionUrl,
                DefaultStatus = x.DefaultStatus,
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.SourceRecord.Id,
                    SourceCode = x.SourceRecord.ThreatSource.Code,
                    SourceName = x.SourceRecord.ThreatSource.Name,
                    ExternalRecordId = x.SourceRecord.ExternalRecordId,
                    RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
                },
                Versions = _db.Set<VulnerabilityAffectedVersion>().AsNoTracking()
                    .Where(y => y.AffectedProductId == x.Id).OrderBy(y => y.Id)
                    .Select(y => new AffectedVersionDto
                    {
                        Id = y.Id,
                        EvidencePath = y.EvidencePath,
                        Version = y.Version,
                        VersionType = y.VersionType,
                        LessThan = y.LessThan,
                        LessThanOrEqual = y.LessThanOrEqual,
                        Status = y.Status,
                        Changes = _db.Set<VulnerabilityAffectedVersionChange>().AsNoTracking()
                            .Where(z => z.AffectedVersionId == y.Id).OrderBy(z => z.Id)
                            .Select(z => new AffectedVersionChangeDto
                            {
                                Id = z.Id,
                                EvidencePath = z.EvidencePath,
                                AtVersion = z.AtVersion,
                                Status = z.Status
                            }).ToList()
                    }).ToList()
            });
    }

    internal IQueryable<ConfigurationDto> Configurations(IQueryable<SourceRecord> selected)
    {
        var ids = selected.Select(r => r.Id);
        return _db.Set<VulnerabilityConfiguration>().AsNoTracking()
            .Where(x => ids.Contains(x.SourceRecordId))
            .OrderByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId).ThenBy(x => x.Id)
            .Select(x => new ConfigurationDto
            {
                Id = x.Id,
                EvidencePath = x.EvidencePath,
                Operator = x.Operator,
                Negate = x.Negate,
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.SourceRecord.Id,
                    SourceCode = x.SourceRecord.ThreatSource.Code,
                    SourceName = x.SourceRecord.ThreatSource.Name,
                    ExternalRecordId = x.SourceRecord.ExternalRecordId,
                    RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
                },
                Nodes = _db.Set<VulnerabilityConfigurationNode>().AsNoTracking()
                    .Where(y => y.ConfigurationId == x.Id).OrderBy(y => y.Id)
                    .Select(y => new ConfigurationNodeDto
                    {
                        Id = y.Id,
                        EvidencePath = y.EvidencePath,
                        ParentNodeId = y.ParentNodeId,
                        Operator = y.Operator,
                        Negate = y.Negate,
                        Matches = _db.Set<VulnerabilityCpeMatch>().AsNoTracking()
                            .Where(z => z.ConfigurationNodeId == y.Id).OrderBy(z => z.Id)
                            .Select(z => new CpeMatchDto
                            {
                                Id = z.Id,
                                EvidencePath = z.EvidencePath,
                                Criteria = z.Criteria,
                                MatchCriteriaId = z.MatchCriteriaId,
                                Vulnerable = z.Vulnerable,
                                VersionStartIncluding = z.VersionStartIncluding,
                                VersionStartExcluding = z.VersionStartExcluding,
                                VersionEndIncluding = z.VersionEndIncluding,
                                VersionEndExcluding = z.VersionEndExcluding,
                                Part = z.Part,
                                Vendor = z.Vendor,
                                Product = z.Product,
                                Version = z.Version,
                                Update = z.Update,
                                Edition = z.Edition,
                                Language = z.Language,
                                TargetSoftware = z.TargetSoftware,
                                TargetHardware = z.TargetHardware,
                                SoftwareEdition = z.SoftwareEdition,
                                Other = z.Other
                            }).ToList()
                    }).ToList()
            });
    }

    internal IQueryable<CveTagDto> Tags(IQueryable<SourceRecord> selected)
    {
        var ids = selected.Select(r => r.Id);
        return _db.Set<VulnerabilityCveTag>().AsNoTracking()
            .Where(x => ids.Contains(x.SourceRecordId))
            .OrderByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId).ThenBy(x => x.Id)
            .Select(x => new CveTagDto
            {
                Id = x.Id,
                EvidencePath = x.EvidencePath,
                Contributor = x.Contributor,
                Tag = x.Tag,
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.SourceRecord.Id,
                    SourceCode = x.SourceRecord.ThreatSource.Code,
                    SourceName = x.SourceRecord.ThreatSource.Name,
                    ExternalRecordId = x.SourceRecord.ExternalRecordId,
                    RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
                }
            });
    }

    internal IQueryable<SsvcAssessmentDto> Ssvc(IQueryable<SourceRecord> selected)
    {
        var ids = selected.Select(r => r.Id);
        return _db.Set<VulnerabilitySsvcAssessment>().AsNoTracking()
            .Where(x => ids.Contains(x.SourceRecordId))
            .OrderByDescending(x => x.SourceRecord.RetrievedAtUtc)
            .ThenByDescending(x => x.SourceRecordId).ThenBy(x => x.Id)
            .Select(x => new SsvcAssessmentDto
            {
                Id = x.Id,
                EvidencePath = x.EvidencePath,
                Contributor = x.Contributor,
                AssessmentVersion = x.AssessmentVersion,
                AssessedAtUtc = x.AssessedAtUtc,
                Role = x.Role,
                Exploitation = x.Exploitation,
                Automatable = x.Automatable,
                TechnicalImpact = x.TechnicalImpact,
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.SourceRecord.Id,
                    SourceCode = x.SourceRecord.ThreatSource.Code,
                    SourceName = x.SourceRecord.ThreatSource.Name,
                    ExternalRecordId = x.SourceRecord.ExternalRecordId,
                    RetrievedAtUtc = x.SourceRecord.RetrievedAtUtc
                }
            });
    }

    internal IQueryable<SnapshotDto> Snapshots(IQueryable<SourceRecord> selected, IQueryable<SourceRecord> all)
    {
        return selected.OrderByDescending(x => x.RetrievedAtUtc).ThenByDescending(x => x.Id)
            .Select(x => new SnapshotDto
            {
                Evidence = new ProvenanceDto
                {
                    SourceRecordId = x.Id,
                    SourceCode = x.ThreatSource.Code,
                    SourceName = x.ThreatSource.Name,
                    ExternalRecordId = x.ExternalRecordId,
                    RetrievedAtUtc = x.RetrievedAtUtc
                },
                PayloadHash = x.PayloadHash,
                IsLatestForSource = !all.Any(r => r.ThreatSourceId == x.ThreatSourceId &&
                    (r.RetrievedAtUtc > x.RetrievedAtUtc || (r.RetrievedAtUtc == x.RetrievedAtUtc && r.Id > x.Id))),
                Metadata = _db.Set<VulnerabilitySnapshotMetadata>().AsNoTracking().Where(m => m.SourceRecordId == x.Id)
                    .Select(m => new SnapshotMetadataDto { Id = m.Id, LastModifiedUtc = m.LastModifiedUtc }).FirstOrDefault(),
                Counts = new NormalizedCountsDto
                {
                    CvssMetric = _db.Set<VulnerabilityCvssMetric>().Count(r => r.SourceRecordId == x.Id),
                    Weakness = _db.Set<VulnerabilityWeakness>().Count(r => r.SourceRecordId == x.Id),
                    Reference = _db.Set<VulnerabilityReference>().Count(r => r.SourceRecordId == x.Id),
                    ReferenceTag = _db.Set<VulnerabilityReferenceTag>().Count(r => r.Reference.SourceRecordId == x.Id),
                    Configuration = _db.Set<VulnerabilityConfiguration>().Count(r => r.SourceRecordId == x.Id),
                    ConfigurationNode = _db.Set<VulnerabilityConfigurationNode>().Count(r => r.Configuration.SourceRecordId == x.Id),
                    CpeMatch = _db.Set<VulnerabilityCpeMatch>().Count(r => r.ConfigurationNode.Configuration.SourceRecordId == x.Id),
                    AffectedProduct = _db.Set<VulnerabilityAffectedProduct>().Count(r => r.SourceRecordId == x.Id),
                    AffectedVersion = _db.Set<VulnerabilityAffectedVersion>().Count(r => r.AffectedProduct.SourceRecordId == x.Id),
                    AffectedVersionChange = _db.Set<VulnerabilityAffectedVersionChange>().Count(r => r.AffectedVersion.AffectedProduct.SourceRecordId == x.Id),
                    SnapshotMetadata = _db.Set<VulnerabilitySnapshotMetadata>().Count(r => r.SourceRecordId == x.Id),
                    CveTag = _db.Set<VulnerabilityCveTag>().Count(r => r.SourceRecordId == x.Id),
                    SsvcAssessment = _db.Set<VulnerabilitySsvcAssessment>().Count(r => r.SourceRecordId == x.Id)
                }
            });
    }

    private static bool AnyRows(NormalizedCountsDto counts)
    {
        return counts.CvssMetric > 0 ||
            counts.Weakness > 0 ||
            counts.Reference > 0 ||
            counts.ReferenceTag > 0 ||
            counts.Configuration > 0 ||
            counts.ConfigurationNode > 0 ||
            counts.CpeMatch > 0 ||
            counts.AffectedProduct > 0 ||
            counts.AffectedVersion > 0 ||
            counts.AffectedVersionChange > 0 ||
            counts.SnapshotMetadata > 0 ||
            counts.CveTag > 0 ||
            counts.SsvcAssessment > 0;
    }

    public async Task<DetailsDto?> GetDetailsAsync(long id, CancellationToken token)
    {
        var selected = _db.SourceRecords.AsNoTracking().Where(r => r.Id == id);
        var all = _db.SourceRecords.AsNoTracking().Where(r => selected.Any(s =>
            r.ExternalRecordId == s.ExternalRecordId ||
            (s.VulnerabilityId != null && r.VulnerabilityId == s.VulnerabilityId)));
        var snapshot = await Snapshots(selected, all).SingleOrDefaultAsync(token);
        if (snapshot == null) return null;
        snapshot.HasNormalizedRows = AnyRows(snapshot.Counts);
        var result = new DetailsDto { Snapshot = snapshot };
        if (snapshot.Counts.CvssMetric > 0)
            result.Cvss = await Cvss(selected).ToListAsync(token);
        if (snapshot.Counts.Weakness > 0)
            result.Weaknesses = await Weaknesses(selected).ToListAsync(token);
        if (snapshot.Counts.Reference > 0)
            result.References = await References(selected).ToListAsync(token);
        if (snapshot.Counts.AffectedProduct > 0)
            result.AffectedProducts = await AffectedProducts(selected).ToListAsync(token);
        if (snapshot.Counts.Configuration > 0)
            result.Configurations = await Configurations(selected).ToListAsync(token);
        if (snapshot.Counts.CveTag > 0)
            result.Tags = await Tags(selected).ToListAsync(token);
        if (snapshot.Counts.SsvcAssessment > 0)
            result.Ssvc = await Ssvc(selected).ToListAsync(token);
        AssembleTrees(result.Configurations);
        return result;
    }

    internal IQueryable<SourceCoverageDto> Coverage(IQueryable<SourceRecord> selected)
    {
        // UNION ALL keeps independent occurrences. Joining the selected evidence once bounds the aggregate.
        var facts = _db.Set<VulnerabilityCvssMetric>().AsNoTracking()
            .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 0 })
            .Concat(_db.Set<VulnerabilityWeakness>().AsNoTracking()
                .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 1 }))
            .Concat(_db.Set<VulnerabilityReference>().AsNoTracking()
                .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 2 }))
            .Concat(_db.Set<VulnerabilityReferenceTag>().AsNoTracking()
                .Select(x => new { EvidenceId = x.Reference.SourceRecordId, Kind = 3 }))
            .Concat(_db.Set<VulnerabilityConfiguration>().AsNoTracking()
                .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 4 }))
            .Concat(_db.Set<VulnerabilityConfigurationNode>().AsNoTracking()
                .Select(x => new { EvidenceId = x.Configuration.SourceRecordId, Kind = 5 }))
            .Concat(_db.Set<VulnerabilityCpeMatch>().AsNoTracking()
                .Select(x => new { EvidenceId = x.ConfigurationNode.Configuration.SourceRecordId, Kind = 6 }))
            .Concat(_db.Set<VulnerabilityAffectedProduct>().AsNoTracking()
                .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 7 }))
            .Concat(_db.Set<VulnerabilityAffectedVersion>().AsNoTracking()
                .Select(x => new { EvidenceId = x.AffectedProduct.SourceRecordId, Kind = 8 }))
            .Concat(_db.Set<VulnerabilityAffectedVersionChange>().AsNoTracking()
                .Select(x => new { EvidenceId = x.AffectedVersion.AffectedProduct.SourceRecordId, Kind = 9 }))
            .Concat(_db.Set<VulnerabilitySnapshotMetadata>().AsNoTracking()
                .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 10 }))
            .Concat(_db.Set<VulnerabilityCveTag>().AsNoTracking()
                .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 11 }))
            .Concat(_db.Set<VulnerabilitySsvcAssessment>().AsNoTracking()
                .Select(x => new { EvidenceId = x.SourceRecordId, Kind = 12 }));
        var rows = from evidence in selected
                   join fact in facts on evidence.Id equals fact.EvidenceId into matches
                   from match in matches.DefaultIfEmpty()
                   select new { evidence.ThreatSource.Code, evidence.Id, Kind = (int?)match.Kind };
        return rows.GroupBy(x => x.Code).Select(group => new SourceCoverageDto
        {
            SourceCode = group.Key,
            SelectedEvidenceCount = group.Select(x => x.Id).Distinct().Count(),
            SelectedWithRows = group.Where(x => x.Kind != null).Select(x => x.Id).Distinct().Count(),
            Counts = new NormalizedCountsDto
            {
                CvssMetric = group.Count(x => x.Kind == 0),
                Weakness = group.Count(x => x.Kind == 1),
                Reference = group.Count(x => x.Kind == 2),
                ReferenceTag = group.Count(x => x.Kind == 3),
                Configuration = group.Count(x => x.Kind == 4),
                ConfigurationNode = group.Count(x => x.Kind == 5),
                CpeMatch = group.Count(x => x.Kind == 6),
                AffectedProduct = group.Count(x => x.Kind == 7),
                AffectedVersion = group.Count(x => x.Kind == 8),
                AffectedVersionChange = group.Count(x => x.Kind == 9),
                SnapshotMetadata = group.Count(x => x.Kind == 10),
                CveTag = group.Count(x => x.Kind == 11),
                SsvcAssessment = group.Count(x => x.Kind == 12)
            }
        });
    }

    public async Task<OverviewDto?> GetOverviewAsync(EvidenceSelection filter, CancellationToken token)
    {
        var cve = filter.CveId;
        var evidence = NormalizedEvidenceSelection.All(_db, cve);
        var sources = await evidence.GroupBy(x => new { x.ThreatSource.Code, x.ThreatSource.Name })
            .OrderBy(g => g.Key.Code).Select(g => new SourceCoverageDto
            {
                SourceCode = g.Key.Code, SourceName = g.Key.Name, TotalEvidenceCount = g.Count(),
                LatestRetrievedAtUtc = g.Max(x => x.RetrievedAtUtc)
            }).ToListAsync(token);
        var available = await _db.Vulnerabilities.AsNoTracking().Where(v => v.CveId == cve).Select(v => "NVD")
            .Concat(_db.CisaKevEntries.AsNoTracking().Where(v => v.CveId == cve).Select(v => "CISA_KEV"))
            .ToListAsync(token);
        if (sources.Count == 0 && available.Count == 0) return null;
        var selected = NormalizedEvidenceSelection.Select(_db, filter);
        var coverage = await Coverage(selected).ToListAsync(token);
        if (filter.SourceRecordId.HasValue && coverage.Count == 0) return null;
        foreach (var source in sources)
        {
            var match = coverage.SingleOrDefault(x => x.SourceCode == source.SourceCode);
            source.Counts = match?.Counts ?? new NormalizedCountsDto();
            source.SelectedEvidenceCount = match?.SelectedEvidenceCount ?? 0;
            source.SelectedWithRows = match?.SelectedWithRows ?? 0;
            source.SelectedWithoutRows = source.SelectedEvidenceCount - source.SelectedWithRows;
        }
        return new OverviewDto
        {
            CveId = cve, Sources = sources,
            AvailableSources = available.Concat(sources.Select(x => x.SourceCode)).Distinct().Order(StringComparer.Ordinal).ToList(),
            TotalEvidenceCount = sources.Sum(x => x.TotalEvidenceCount),
            LatestRetrievedAtUtc = sources.Select(x => x.LatestRetrievedAtUtc).Max(),
            SelectedEvidenceCount = sources.Sum(x => x.SelectedEvidenceCount),
            SelectedWithRows = sources.Sum(x => x.SelectedWithRows),
            SelectedWithoutRows = sources.Sum(x => x.SelectedWithoutRows),
            HasNormalizedRows = sources.Any(x => x.SelectedWithRows > 0),
            Counts = new NormalizedCountsDto
            {
                CvssMetric = sources.Sum(x => x.Counts.CvssMetric),
                Weakness = sources.Sum(x => x.Counts.Weakness),
                Reference = sources.Sum(x => x.Counts.Reference),
                ReferenceTag = sources.Sum(x => x.Counts.ReferenceTag),
                Configuration = sources.Sum(x => x.Counts.Configuration),
                ConfigurationNode = sources.Sum(x => x.Counts.ConfigurationNode),
                CpeMatch = sources.Sum(x => x.Counts.CpeMatch),
                AffectedProduct = sources.Sum(x => x.Counts.AffectedProduct),
                AffectedVersion = sources.Sum(x => x.Counts.AffectedVersion),
                AffectedVersionChange = sources.Sum(x => x.Counts.AffectedVersionChange),
                SnapshotMetadata = sources.Sum(x => x.Counts.SnapshotMetadata),
                CveTag = sources.Sum(x => x.Counts.CveTag),
                SsvcAssessment = sources.Sum(x => x.Counts.SsvcAssessment)
            }
        };
    }
}
