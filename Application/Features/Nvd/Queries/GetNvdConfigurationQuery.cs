using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;

namespace ThreatusionProj.Application.Features.Nvd.Queries;

public class GetNvdConfigurationQuery : IRequest<NvdConfigurationDto>
{
}
