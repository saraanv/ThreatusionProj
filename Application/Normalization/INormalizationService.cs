using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Normalization;

public interface INormalizationService
{
    Task<NormalizationResultDto> NormalizeAsync(SourceRecord record, CancellationToken token);
}
