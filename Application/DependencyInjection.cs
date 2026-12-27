using MediatR;
using ThreatusionProj.Application.Interfaces.Services;
using ThreatusionProj.Application.Services;

namespace ThreatusionProj.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        services.AddMediatR(configuration => configuration.RegisterServicesFromAssembly(typeof(DependencyInjection).Assembly));
        services.AddScoped<INvdImportService, NvdImportService>();
        services.AddScoped<NvdSinglePageImportService>();
        services.AddScoped<CisaKevImportService>();
        services.AddScoped<IngestionRunTracker>();
        return services;
    }
}
