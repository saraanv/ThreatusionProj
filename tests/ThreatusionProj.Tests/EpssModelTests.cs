using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Tests;

public class EpssModelTests
{
    private static IModel GetModel()
    {
        using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
        return db.GetService<IDesignTimeModel>().Model;
    }

    [Fact]
    public void ScoreColumnsPreserveDatesAndDecimalPrecision()
    {
        var entity = GetModel().FindEntityType(typeof(VulnerabilityEpssScore))!;
        Assert.Equal("VulnerabilityEpssScores", entity.GetTableName());
        Assert.Equal("Id", Assert.Single(entity.FindPrimaryKey()!.Properties).Name);
        Assert.All(entity.GetProperties(), property => Assert.False(property.IsNullable));
        Assert.Equal(50, entity.FindProperty("CveId")!.GetMaxLength());
        Assert.Equal("date", entity.FindProperty("ScoreDate")!.GetColumnType());
        var checks = entity.GetCheckConstraints().ToDictionary(c => c.Name!, c => c.Sql);
        foreach (var name in new[] { "EpssScore", "Percentile" })
        {
            var property = entity.FindProperty(name)!;
            Assert.Equal(12, property.GetPrecision());
            Assert.Equal(10, property.GetScale());
            Assert.Equal("numeric(12,10)", property.GetColumnType());
            Assert.Equal($"\"{name}\" BETWEEN 0 AND 1", checks[$"CK_VulnerabilityEpssScores_{name}"]);
        }
    }

    [Fact]
    public void OnlySourceRecordIsUniqueAcrossObservations()
    {
        var entity = GetModel().FindEntityType(typeof(VulnerabilityEpssScore))!;
        var foreignKey = Assert.Single(entity.GetForeignKeys());
        Assert.Equal(typeof(SourceRecord), foreignKey.PrincipalEntityType.ClrType);
        Assert.Equal("SourceRecordId", Assert.Single(foreignKey.Properties).Name);
        Assert.True(foreignKey.IsRequired);
        Assert.True(foreignKey.IsUnique);
        Assert.Equal(DeleteBehavior.Restrict, foreignKey.DeleteBehavior);

        var indexes = entity.GetIndexes().ToDictionary(
            index => string.Join(",", index.Properties.Select(p => p.Name)), index => index.IsUnique);
        Assert.Equal(5, indexes.Count);
        Assert.True(indexes["SourceRecordId"]);
        Assert.False(indexes["CveId,ScoreDate"]);
        Assert.False(indexes["ScoreDate"]);
        Assert.False(indexes["EpssScore"]);
        Assert.False(indexes["Percentile"]);
    }

    [Fact]
    public void ExistingEvidenceModelStillSupportsUnlinkedRecords()
    {
        var model = GetModel();
        Type[] existing =
        {
            typeof(Vulnerability), typeof(ThreatSource), typeof(SourceRecord), typeof(CisaKevEntry),
            typeof(IngestionRun), typeof(VulnerabilityCvssMetric), typeof(VulnerabilityWeakness),
            typeof(VulnerabilityReference), typeof(VulnerabilityReferenceTag), typeof(VulnerabilityConfiguration),
            typeof(VulnerabilityConfigurationNode), typeof(VulnerabilityCpeMatch), typeof(VulnerabilityAffectedProduct),
            typeof(VulnerabilityAffectedVersion), typeof(VulnerabilityAffectedVersionChange),
            typeof(VulnerabilitySnapshotMetadata), typeof(VulnerabilityCveTag), typeof(VulnerabilitySsvcAssessment)
        };
        Assert.All(existing, type => Assert.NotNull(model.FindEntityType(type)));
        Assert.True(model.FindEntityType(typeof(SourceRecord))!.FindProperty("VulnerabilityId")!.IsNullable);
    }
}
