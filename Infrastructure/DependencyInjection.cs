using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Infrastructure.Normalization;
using ThreatusionProj.Application.Interfaces.Repositories;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Infrastructure.ExternalServices.CisaKev;
using ThreatusionProj.Infrastructure.ExternalServices.Epss;
using ThreatusionProj.Infrastructure.ExternalServices.Nvd;
using ThreatusionProj.Infrastructure.Repositories;

namespace ThreatusionProj.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<ISourceNormalizationParser, NvdNormalizationParser>();
        services.AddSingleton<ISourceNormalizationParser, CisaKevNormalizationParser>();
        services.AddScoped<INormalizationRepository, NormalizationRepository>();
        services.AddScoped<IVulnerabilityRepository, VulnerabilityRepository>();
        services.AddScoped<IThreatSourceRepository, ThreatSourceRepository>();
        services.AddScoped<INormalizedIntelligenceRepository, NormalizedIntelligenceRepository>();
        services.AddScoped<ISourceRecordRepository, SourceRecordRepository>();
        services.AddScoped<ICisaKevRepository, CisaKevRepository>();
        services.AddScoped<IUnitOfWork, UnitOfWork>();
        services.AddScoped<IIngestionRunRepository, IngestionRunRepository>();
        services.AddScoped<IEpssRepository, EpssRepository>();
        services.AddScoped<IEpssReadRepository, EpssReadRepository>();
        services.AddScoped<IFusionEvidenceReader, FusionEvidenceReader>();
        services.AddHttpClient<IEpssClient, EpssClient>(client =>
        {
            client.Timeout = TimeSpan.FromSeconds(15);
            client.MaxResponseContentBufferSize = 65536;
        });
        services.AddHttpClient<INvdClient, NvdClient>(client =>
        {
            client.BaseAddress = new Uri("https://services.nvd.nist.gov/rest/json/");
            client.Timeout = TimeSpan.FromSeconds(Math.Clamp(
                configuration.GetValue("Ingestion:Nvd:RequestTimeoutSeconds", 30), 1, 300));
        });
        services.AddHttpClient<ICisaKevClient, CisaKevClient>(client =>
        {
            client.Timeout = TimeSpan.FromSeconds(Math.Clamp(
                configuration.GetValue("Ingestion:CisaKev:RequestTimeoutSeconds", 60), 1, 300));
        });
        return services;
    }
}
