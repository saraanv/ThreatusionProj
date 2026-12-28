using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Normalization;

public interface INormalizationRepository
{
    Task<NormalizationStatus> PersistAsync(SourceRecord record, NormalizationBatch batch, CancellationToken token);
}
