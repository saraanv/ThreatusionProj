using Microsoft.EntityFrameworkCore;

namespace ThreatusionProj.Data;

public static class DependencyInjection
{
    public static IServiceCollection AddData(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddDbContext<ThreatFusionDbContext>(options =>
            options.UseSqlServer(configuration.GetConnectionString("ThreatFusionDb")));
        return services;
    }
}
