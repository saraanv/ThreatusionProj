using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Tests;

internal sealed class ExecutionTestRepository : INormalizationRepository
{
    public long? BlockId { get; set; }
    private readonly LocalNormalizationRepository _local = new();

    public Task<NormalizationStatus> PersistAsync(SourceRecord record, NormalizationBatch batch, CancellationToken token)
    {
        if (record.Id == BlockId) return WaitForCancellation(token);
        return record.Id switch
        {
            6 => Task.FromResult(NormalizationStatus.Conflict),
            7 => Task.FromResult(NormalizationStatus.DigestCollision),
            8 => throw new InvalidOperationException("private details"),
            _ => _local.PersistAsync(record, batch, token)
        };
    }

    private static async Task<NormalizationStatus> WaitForCancellation(CancellationToken token)
    {
        await Task.Delay(Timeout.Infinite, token);
        return NormalizationStatus.Failed;
    }
}
