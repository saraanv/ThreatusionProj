using MediatR;
using ThreatusionProj.Application.DTOs.Nvd;

namespace ThreatusionProj.Application.Features.Nvd.Queries;

public class GetNvdConfigurationQueryHandler : IRequestHandler<GetNvdConfigurationQuery, NvdConfigurationDto>
{
    private readonly IConfiguration _configuration;
    private readonly IHostEnvironment _environment;

    public GetNvdConfigurationQueryHandler(IConfiguration configuration, IHostEnvironment environment)
    {
        _configuration = configuration;
        _environment = environment;
    }

    public Task<NvdConfigurationDto> Handle(GetNvdConfigurationQuery request, CancellationToken cancellationToken)
    {
        var result = new NvdConfigurationDto { Environment = _environment.EnvironmentName,
            ApiKeyLoaded = !string.IsNullOrWhiteSpace(_configuration["Nvd:ApiKey"]) ||
                !string.IsNullOrWhiteSpace(_configuration["NVD_API_KEY"]) };
        return Task.FromResult(result);
    }
}
