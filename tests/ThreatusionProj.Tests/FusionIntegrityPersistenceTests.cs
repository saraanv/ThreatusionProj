using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using ThreatusionProj.Application.Fusion;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Migrations.PostgreSql;
using static ThreatusionProj.Tests.FusionPreparationTests;

namespace ThreatusionProj.Tests;

public sealed class FusionIntegrityPersistenceTests
{
    private const string Previous = "20261229190409_AddFusionPersistence";
    private const string Amendment = "20261230164052_AmendFusionEvidenceIntegrity";

    [Theory]
    [InlineData(null, Integrity.Missing, "missing")]
    [InlineData("", Integrity.Missing, "missing")]
    [InlineData("   ", Integrity.Malformed, "malformed")]
    [InlineData("bad ", Integrity.Malformed, "malformed")]
    [InlineData("lower", Integrity.Malformed, "malformed")]
    [InlineData("long", Integrity.Malformed, "malformed")]
    [InlineData("match", Integrity.Valid, "valid")]
    [InlineData("different", Integrity.Mismatch, "mismatch")]
    public void PreservesPhase5CValues(string? input, Integrity expected, string status)
    {
        var row = Epss();
        var original = input switch
        {
            "lower" => new string('a', 64),
            "long" => new string('A', 65),
            "match" => row.PayloadHash,
            "different" => new string('A', 64),
            _ => input
        };
        var request = new FusionRequest(Cve, Now, FusionMode.Observed);
        var decision = Assert.Single(FusionPreparer.Prepare(new FusionInput(request,
            [row with { PayloadHash = original }]), new(), default).Candidates);
        Assert.Equal(expected, decision.Integrity);
        var evidence = new FusionAssessmentEvidence
        {
            OriginalPayloadHash = decision.PayloadHash,
            ComputedPayloadHash = decision.ComputedHash,
            IntegrityStatus = EvidenceIntegrityPersistence.Validate(decision.PayloadHash,
                decision.ComputedHash, decision.Integrity)
        };
        Assert.Equal(original, evidence.OriginalPayloadHash);
        Assert.Equal(row.PayloadHash, evidence.ComputedPayloadHash);
        Assert.Equal(status, evidence.IntegrityStatus);
    }

    [Fact]
    public void UnavailableDigestAndInconsistentComparisons()
    {
        var a = new string('A', 64);
        var b = new string('B', 64);
        Assert.Equal("missing", EvidenceIntegrityPersistence.Validate("", null, Integrity.Missing));
        Assert.Equal("malformed", EvidenceIntegrityPersistence.Validate(" ", null, Integrity.Malformed));
        (string? Original, string? Computed, Integrity Status)[] invalid =
        [
            (a, null, Integrity.Valid), (a, null, Integrity.Mismatch), (null, a, Integrity.Valid),
            (a, b, Integrity.Valid), (a, a, Integrity.Mismatch), ("x", a, Integrity.Mismatch),
            (" ", a, Integrity.Missing), ("", a, Integrity.Malformed), (a, b, Integrity.Malformed),
            (null, a.ToLowerInvariant(), Integrity.Missing), (null, "", Integrity.Missing),
            ("\0", a, Integrity.Malformed), (a, a, (Integrity)99)
        ];
        foreach (var item in invalid)
            Assert.Throws<ArgumentException>(() =>
                EvidenceIntegrityPersistence.Validate(item.Original, item.Computed, item.Status));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GuardIsFirstAndTransactional(bool forward)
    {
        var migration = new AmendFusionEvidenceIntegrity();
        var operations = forward ? migration.UpOperations : migration.DownOperations;
        var guard = Assert.IsType<SqlOperation>(operations[0]);
        Assert.False(guard.SuppressTransaction);
        Assert.Single(operations.OfType<SqlOperation>());
        var rename = Assert.Single(operations.OfType<RenameColumnOperation>());
        Assert.Equal(forward ? "PayloadHash" : "OriginalPayloadHash", rename.Name);
        Assert.Equal(forward ? "OriginalPayloadHash" : "PayloadHash", rename.NewName);
        Assert.All(operations.Skip(1), operation =>
        {
            var table = operation switch
            {
                RenameColumnOperation x => x.Table,
                AlterColumnOperation x => x.Table,
                AddColumnOperation x => x.Table,
                DropColumnOperation x => x.Table,
                AddCheckConstraintOperation x => x.Table,
                DropCheckConstraintOperation x => x.Table,
                _ => throw new InvalidOperationException("Unexpected migration operation")
            };
            Assert.Equal("FusionAssessmentEvidence", table);
        });
        using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
        var sql = db.GetService<IMigrator>().GenerateScript(forward ? Previous : Amendment,
            forward ? Amendment : Previous);
        var ddl = sql.IndexOf("ALTER TABLE", StringComparison.Ordinal);
        var history = sql.IndexOf("__EFMigrationsHistory", StringComparison.Ordinal);
        Assert.StartsWith("START TRANSACTION;", sql);
        Assert.EndsWith("COMMIT;", sql.TrimEnd());
        Assert.Equal(1, sql.Split("COMMIT;").Length - 1);
        var locked = sql.IndexOf("LOCK TABLE \"FusionAssessmentEvidence\" IN ACCESS EXCLUSIVE MODE;", StringComparison.Ordinal);
        var check = sql.IndexOf("IF EXISTS (SELECT 1 FROM \"FusionAssessmentEvidence\")", StringComparison.Ordinal);
        Assert.True(locked > 0 && locked < check && check < ddl && ddl < history);
        Assert.Contains("row_security_active", sql[..check]);
        Assert.Contains("RAISE EXCEPTION", sql[check..ddl]);
        Assert.DoesNotContain("UPDATE ", sql);
        Assert.DoesNotContain("TRUNCATE ", sql);
        Assert.DoesNotContain("DEFAULT ", sql);
        Assert.DoesNotContain("DROP TABLE", sql);
        Assert.DoesNotContain("DELETE FROM \"Fusion", sql);
        Assert.DoesNotContain("SourceRecords", sql);
        Assert.Contains(Amendment, sql[history..]);
        if (forward)
        {
            Assert.DoesNotContain("DROP COLUMN", sql);
            Assert.Contains("INSERT INTO \"__EFMigrationsHistory\"", sql);
            Assert.Contains("CK_FusionAssessmentEvidence_IntegrityConsistency", sql);
        }
        else
        {
            Assert.Equal(new[] { "ComputedPayloadHash", "IntegrityStatus" },
                operations.OfType<DropColumnOperation>().Select(x => x.Name));
            Assert.Contains("DELETE FROM \"__EFMigrationsHistory\"", sql);
        }
    }
}
