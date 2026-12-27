using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace ThreatusionProj.Data;

public static class DependencyInjection
{
    public static IServiceCollection AddData(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.AddDbContext<ThreatFusionDbContext>(options =>
        {
            options.UseNpgsql(
                configuration.GetConnectionString("ThreatFusionDb"),
                npgsqlOptions =>
                {
                    npgsqlOptions.CommandTimeout(120);

                    npgsqlOptions.EnableRetryOnFailure(
                        maxRetryCount: 3,
                        maxRetryDelay: TimeSpan.FromSeconds(10),
                        errorCodesToAdd: null);
                });
        });

        return services;
    }
}