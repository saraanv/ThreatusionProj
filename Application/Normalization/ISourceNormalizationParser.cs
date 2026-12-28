using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Normalization;

public interface ISourceNormalizationParser
{
    string Code { get; }
    NormalizationBatch Parse(SourceRecord record, CancellationToken token = default);
}
