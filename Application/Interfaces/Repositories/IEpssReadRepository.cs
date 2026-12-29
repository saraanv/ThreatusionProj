using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Features.Epss.Queries;

namespace ThreatusionProj.Application.Interfaces.Repositories;

public interface IEpssReadRepository
{
    Task<EpssScoreDto?> GetLatestAsync(string cveId, CancellationToken token);
    Task<(EpssScoreDto? Latest, int Count)> GetSummaryAsync(string cveId, CancellationToken token);
    Task<EpssScoreDto?> GetEvidenceAsync(long sourceRecordId, CancellationToken token);
    Task<NormalizedPage<EpssScoreDto>> GetHistoryAsync(GetEpssHistoryQuery query, CancellationToken token);
}
