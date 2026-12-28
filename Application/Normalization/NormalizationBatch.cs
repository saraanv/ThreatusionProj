using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Normalization;

public sealed class NormalizationBatch
{
    public List<object> Rows { get; } = [];
    public List<string> Warnings { get; } = [];
}
