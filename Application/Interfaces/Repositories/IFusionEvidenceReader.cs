using ThreatusionProj.Application.Fusion;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface IFusionEvidenceReader
{
    Task<FusionInput> ReadAsync(FusionRequest request, CancellationToken token);
}
