using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Tests;

public class FusionModelTests
{
    private static ThreatFusionDbContext OfflineContext()
    {
        return new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
    }

    private static IEntityType Entity<T>()
    {
        using var db = OfflineContext();
        return db.GetService<IDesignTimeModel>().Model.FindEntityType(typeof(T))!;
    }

    [Fact]
    public void SnapshotMatchesModelAndMigrationAddsOnlyFusionTablesAndIndexes()
    {
        using var db = OfflineContext();
        var snapshot = db.GetService<IMigrationsAssembly>().ModelSnapshot!;
        var saved = db.GetService<IModelRuntimeInitializer>().Initialize(snapshot.Model, designTime: true);
        var current = db.GetService<IDesignTimeModel>().Model;
        var differ = db.GetService<IMigrationsModelDiffer>();
        Assert.False(differ.HasDifferences(saved.GetRelationalModel(), current.GetRelationalModel()));

        var migration = new ThreatusionProj.Migrations.PostgreSql.AddFusionPersistence();
        var differences = migration.UpOperations;
        Assert.Equal(new[] { "FusionAssessmentEvidence", "FusionAssessments" },
            migration.DownOperations.Select(operation => Assert.IsType<DropTableOperation>(operation).Name));

        Assert.Equal(new[] { "FusionAssessmentEvidence", "FusionAssessments" },
            differences.OfType<CreateTableOperation>().Select(x => x.Name).Order(StringComparer.Ordinal));
        var indexes = differences.OfType<CreateIndexOperation>().ToArray();
        Assert.Equal(3, indexes.Length);
        Assert.All(indexes, x => Assert.Contains(x.Table, new[] { "FusionAssessments", "FusionAssessmentEvidence" }));
        Assert.Equal(5, differences.Count);
    }

    [Fact]
    public void AssessmentColumnsAndIdentity()
    {
        var entity = Entity<FusionAssessment>();
        Assert.Equal("FusionAssessments", entity.GetTableName());
        Assert.Equal("PK_FusionAssessments", entity.FindPrimaryKey()!.GetName());
        Assert.Equal("Id", Assert.Single(entity.FindPrimaryKey()!.Properties).Name);
        var id = entity.FindProperty("Id")!;
        Assert.Equal(ValueGenerated.OnAdd, id.ValueGenerated);
        Assert.Equal(NpgsqlValueGenerationStrategy.IdentityByDefaultColumn, id.GetValueGenerationStrategy());
        Assert.Empty(entity.GetForeignKeys());
        Assert.Equal(5, entity.FindProperty("Score")!.GetPrecision());
        Assert.Equal(2, entity.FindProperty("Score")!.GetScale());
        VerifyColumns(entity, new Dictionary<string, string>
        {
            ["Id"] = "bigint", ["CveId"] = "character varying(50)",
            ["AsOfUtc"] = "timestamp with time zone", ["GeneratedAtUtc"] = "timestamp with time zone",
            ["PolicyVersion"] = "character varying(100)", ["EngineVersion"] = "character varying(100)",
            ["Mode"] = "character varying(16)", ["Tier"] = "character varying(16)",
            ["Quality"] = "character varying(16)", ["Score"] = "numeric(5,2)",
            ["PolicyHash"] = "char(64)", ["Fingerprint"] = "char(64)", ["ResultHash"] = "char(64)",
            ["Policy"] = "jsonb", ["Decision"] = "jsonb"
        }, "Score");
    }

    [Fact]
    public void EvidenceColumnsAndRestrictedRelationships()
    {
        var entity = Entity<FusionAssessmentEvidence>();
        Assert.Equal("FusionAssessmentEvidence", entity.GetTableName());
        Assert.Equal("PK_FusionAssessmentEvidence", entity.FindPrimaryKey()!.GetName());
        Assert.Equal(new[] { "AssessmentId", "SourceRecordId" }, entity.FindPrimaryKey()!.Properties.Select(x => x.Name));
        VerifyColumns(entity, new Dictionary<string, string>
        {
            ["AssessmentId"] = "bigint", ["SourceRecordId"] = "bigint",
            ["SourceCode"] = "character varying(30)", ["ExternalRecordId"] = "character varying(150)",
            ["RetrievedAtUtc"] = "timestamp with time zone", ["EffectiveAtUtc"] = "timestamp with time zone",
            ["EffectiveDate"] = "date", ["OriginalPayloadHash"] = "text",
            ["ComputedPayloadHash"] = "text", ["IntegrityStatus"] = "character varying(16)",
            ["Disposition"] = "character varying(16)", ["Observation"] = "jsonb"
        }, "EffectiveAtUtc", "EffectiveDate", "OriginalPayloadHash", "ComputedPayloadHash");
        var keys = entity.GetForeignKeys().ToDictionary(x => Assert.Single(x.Properties).Name);
        Assert.Equal(2, keys.Count);
        Assert.Equal(typeof(FusionAssessment), keys["AssessmentId"].PrincipalEntityType.ClrType);
        Assert.Equal(typeof(SourceRecord), keys["SourceRecordId"].PrincipalEntityType.ClrType);
        Assert.Null(keys["SourceRecordId"].PrincipalToDependent);
        Assert.All(keys.Values, fk =>
        {
            Assert.True(fk.IsRequired);
            Assert.False(fk.IsUnique);
            Assert.Equal(DeleteBehavior.Restrict, fk.DeleteBehavior);
        });
    }

    private static void VerifyColumns(IEntityType entity, Dictionary<string, string> expected, params string[] nullable)
    {
        Assert.False(typeof(BaseEntity).IsAssignableFrom(entity.ClrType));
        Assert.Equal(expected.Count, entity.GetProperties().Count());
        foreach (var property in entity.GetProperties())
        {
            Assert.Equal(property.Name, property.GetColumnName());
            Assert.Equal(expected[property.Name], property.GetColumnType());
            Assert.Equal(nullable.Contains(property.Name), property.IsNullable);
        }
    }

    [Fact]
    public void IndexesPreserveOrderingAndUniqueness()
    {
        var indexes = Entity<FusionAssessment>().GetIndexes().ToDictionary(x => x.GetDatabaseName()!);
        Assert.Equal(2, indexes.Count);
        var unique = indexes["IX_FusionAssessments_Fingerprint"];
        Assert.True(unique.IsUnique);
        Assert.Equal("Fingerprint", Assert.Single(unique.Properties).Name);
        var history = indexes["IX_FusionAssessments_History"];
        Assert.False(history.IsUnique);
        Assert.Equal(new[] { "CveId", "Mode", "PolicyVersion", "AsOfUtc", "GeneratedAtUtc", "Id" },
            history.Properties.Select(x => x.Name));
        Assert.Equal(new[] { false, false, false, true, true, true }, history.IsDescending);
        var reverse = Assert.Single(Entity<FusionAssessmentEvidence>().GetIndexes());
        Assert.False(reverse.IsUnique);
        Assert.Equal(new[] { "SourceRecordId", "AssessmentId" }, reverse.Properties.Select(x => x.Name));
    }

    [Fact]
    public void CheckConstraintsHaveExpectedPostgreSqlPredicates()
    {
        VerifyChecks(Entity<FusionAssessment>(), new Dictionary<string, string>
        {
            ["CveId"] = "\"CveId\" COLLATE \"C\" ~ '^CVE-[0-9]{4}-[0-9]{4,}$'",
            ["Time"] = "\"AsOfUtc\" <= \"GeneratedAtUtc\"",
            ["Mode"] = "\"Mode\" IN ('observed', 'reconstruction')",
            ["PolicyVersion"] = "\"PolicyVersion\" ~ '[^[:space:]]'",
            ["EngineVersion"] = "\"EngineVersion\" ~ '[^[:space:]]'",
            ["Tier"] = "\"Tier\" IN ('urgent', 'standard', 'insufficient')",
            ["Quality"] = "\"Quality\" IN ('supported', 'review', 'insufficient')",
            ["Score"] = "\"Score\" IS NULL OR \"Score\" BETWEEN 0 AND 100",
            ["TierScore"] = "\"Tier\" = 'urgent' OR (\"Tier\" = 'standard' AND \"Score\" IS NOT NULL) OR (\"Tier\" = 'insufficient' AND \"Score\" IS NULL)",
            ["PolicyHash"] = "\"PolicyHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'",
            ["Policy"] = "jsonb_typeof(\"Policy\") = 'object'",
            ["Fingerprint"] = "\"Fingerprint\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'",
            ["ResultHash"] = "\"ResultHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'",
            ["Decision"] = "jsonb_typeof(\"Decision\") = 'object'"
        });
        VerifyChecks(Entity<FusionAssessmentEvidence>(), new Dictionary<string, string>
        {
            ["SourceCode"] = "\"SourceCode\" ~ '[^[:space:]]'",
            ["ExternalRecordId"] = "\"ExternalRecordId\" ~ '[^[:space:]]'",
            ["Disposition"] = "\"Disposition\" IN ('selected', 'alternate', 'excluded', 'disputed')",
            ["EffectiveTime"] = "\"EffectiveAtUtc\" IS NULL OR \"EffectiveDate\" IS NULL",
            ["ComputedPayloadHash"] = "\"ComputedPayloadHash\" IS NULL OR \"ComputedPayloadHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$'",
            ["IntegrityStatus"] = "\"IntegrityStatus\" COLLATE \"C\" IN ('valid', 'missing', 'malformed', 'mismatch')",
            ["IntegrityConsistency"] = "CASE \"IntegrityStatus\" COLLATE \"C\"\n    WHEN 'missing' THEN \"OriginalPayloadHash\" IS NULL OR \"OriginalPayloadHash\" COLLATE \"C\" = ''\n    WHEN 'malformed' THEN \"OriginalPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" <> '' AND \"OriginalPayloadHash\" COLLATE \"C\" !~ '^[0-9A-F]{64}$'\n    WHEN 'valid' THEN \"OriginalPayloadHash\" IS NOT NULL AND \"ComputedPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" = \"ComputedPayloadHash\"\n    WHEN 'mismatch' THEN \"OriginalPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" ~ '^[0-9A-F]{64}$' AND \"ComputedPayloadHash\" IS NOT NULL AND \"OriginalPayloadHash\" COLLATE \"C\" <> \"ComputedPayloadHash\"\n    ELSE FALSE\nEND",
            ["Observation"] = "jsonb_typeof(\"Observation\") = 'object'"
        });
    }

    private static void VerifyChecks(IEntityType entity, Dictionary<string, string> expected)
    {
        var checks = entity.GetCheckConstraints().ToDictionary(x => x.Name!, x => x.Sql);
        Assert.Equal(expected.Count, checks.Count);
        foreach (var pair in expected)
            Assert.Equal(pair.Value, checks[$"CK_{entity.GetTableName()}_{pair.Key}"]);
    }

    [Theory]
    [InlineData("EPSS")]
    [InlineData("CISA_KEV")]
    public void TracksAssessmentWithOnlyUnlinkedEvidence(string code)
    {
        using var db = OfflineContext();
        var source = new SourceRecord
        {
            Id = 42, ExternalRecordId = "CVE-2021-44228", ThreatSourceId = 1,
            ThreatSource = new ThreatSource { Id = 1, Code = code }
        };
        db.Attach(source);
        var assessment = new FusionAssessment { CveId = source.ExternalRecordId };
        assessment.Evidence.Add(new FusionAssessmentEvidence
        {
            SourceRecord = source, SourceCode = code, ExternalRecordId = source.ExternalRecordId
        });
        db.FusionAssessments.Add(assessment);
        var child = Assert.Single(db.FusionAssessmentEvidence.Local);
        Assert.Same(assessment, child.Assessment);
        Assert.Equal(source.Id, child.SourceRecordId);
        Assert.Null(source.VulnerabilityId);
        Assert.Empty(db.Vulnerabilities.Local);
        Assert.Empty(db.CisaKevEntries.Local);
        Assert.Equal(EntityState.Unchanged, db.Entry(source).State);
    }
}
