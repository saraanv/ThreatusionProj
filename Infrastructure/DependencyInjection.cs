using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Infrastructure.ExternalServices.CisaKev;
using ThreatusionProj.Infrastructure.ExternalServices.Nvd;
using ThreatusionProj.Infrastructure.Repositories;

namespace ThreatusionProj.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services)
    {
        services.AddScoped<IVulnerabilityRepository, VulnerabilityRepository>();
        services.AddScoped<IThreatSourceRepository, ThreatSourceRepository>();
        services.AddScoped<ISourceRecordRepository, SourceRecordRepository>();
        services.AddScoped<ICisaKevRepository, CisaKevRepository>();
        services.AddScoped<IUnitOfWork, UnitOfWork>();
        services.AddHttpClient<INvdClient, NvdClient>(client =>
        {
            client.BaseAddress = new Uri("https://services.nvd.nist.gov/rest/json/");
        });
        services.AddHttpClient<ICisaKevClient, CisaKevClient>();
        return services;
    }
}
