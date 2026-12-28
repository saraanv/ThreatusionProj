namespace ThreatusionProj.Tests;

public sealed class LocalPostgresFactAttribute : FactAttribute
{
    public LocalPostgresFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("THREATFUSION_LOCAL_TEST") != "isolated")
            Skip = "Requires a disposable local threatfusion_normalization_test database with Phase 3A schema.";
    }
}
