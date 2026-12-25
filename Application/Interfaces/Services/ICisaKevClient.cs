using ThreatusionProj.Application.DTOs.CisaKev;

namespace ThreatusionProj.Application.Interfaces.Services;

public interface ICisaKevClient
{
    Task<CisaKevFeed> GetFeedAsync(CancellationToken cancellationToken);
}
