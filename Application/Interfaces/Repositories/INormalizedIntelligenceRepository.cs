using ThreatusionProj.Application.DTOs.Normalized;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface INormalizedIntelligenceRepository
{
    Task<NormalizedPage<CvssMetricDto>?> GetCvssAsync(EvidenceSelection filter, CancellationToken token);
    Task<NormalizedPage<WeaknessDto>?> GetWeaknessesAsync(EvidenceSelection filter, CancellationToken token);
    Task<NormalizedPage<ReferenceDto>?> GetReferencesAsync(EvidenceSelection filter, CancellationToken token);
    Task<NormalizedPage<AffectedProductDto>?> GetAffectedProductsAsync(EvidenceSelection filter, CancellationToken token);
    Task<NormalizedPage<ConfigurationDto>?> GetConfigurationsAsync(EvidenceSelection filter, CancellationToken token);
    Task<NormalizedPage<CveTagDto>?> GetTagsAsync(EvidenceSelection filter, CancellationToken token);
    Task<NormalizedPage<SsvcAssessmentDto>?> GetSsvcAsync(EvidenceSelection filter, CancellationToken token);
    Task<NormalizedPage<SnapshotDto>?> GetSnapshotsAsync(EvidenceSelection filter, CancellationToken token);
    Task<OverviewDto?> GetOverviewAsync(EvidenceSelection filter, CancellationToken token);
    Task<DetailsDto?> GetDetailsAsync(long id, CancellationToken token);
}
