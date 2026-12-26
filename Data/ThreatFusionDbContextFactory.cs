using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace ThreatusionProj.Data;

public class ThreatFusionDbContextFactory : IDesignTimeDbContextFactory<ThreatFusionDbContext>
{
    public ThreatFusionDbContext CreateDbContext(string[] args)
    {
        var configuration = new ConfigurationBuilder()
            .SetBasePath(Directory.GetCurrentDirectory())
            .AddJsonFile("appsettings.json", optional: true)
            .AddJsonFile("secrets.json", optional: true)
            .AddUserSecrets<ThreatFusionDbContext>(optional: true)
            .AddEnvironmentVariables()
            .Build();

        var connectionString = configuration.GetConnectionString("ThreatFusionDb")
            ?? throw new InvalidOperationException("ThreatFusionDb connection string is missing.");

        var options = new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql(connectionString)
            .Options;
        return new ThreatFusionDbContext(options);
    }
}
