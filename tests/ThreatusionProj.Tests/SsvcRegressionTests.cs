using Microsoft.EntityFrameworkCore;
using ThreatusionProj.Application.DTOs.Normalized;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Data;
using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Normalization;
using ThreatusionProj.Infrastructure.Repositories;

namespace ThreatusionProj.Tests;

public sealed class SsvcRegressionTests
{
    // Reported option shape with a synthetic timestamp for UTC conversion coverage.
    private const string Fixture = """
        {"id":"CVE-2026-104931","metrics":{"ssvcV203":[
          {"source":"134c704f-9b21-4f2e-91b3-4a467353bcc0","ssvcData":{
            "version":"2.0.3","role":"CISA Coordinator","timestamp":"2026-01-02T03:00:00+03:00",
            "options":[{"exploitation":"none"},{"automatable":"no"},{"technicalImpact":"partial"}]}}
        ]}}
        """;

    private static SourceRecord Evidence()
    {
        return new SourceRecord
        {
            Id = 1, ExternalRecordId = "CVE-2026-104931", PayloadJson = Fixture, PayloadHash = "original",
            ThreatSource = new ThreatSource { Code = "NVD", Name = "NVD" }
        };
    }

    [Fact]
    public void ReportedOptions()
    {
        var record = Evidence();
        var result = new NvdNormalizationParser().Parse(record);
        var row = Assert.IsType<VulnerabilitySsvcAssessment>(Assert.Single(result.Rows));
        Assert.Empty(result.Warnings);
        Assert.Equal(("none", "no", "partial"), (row.Exploitation, row.Automatable, row.TechnicalImpact));
        Assert.Equal("2.0.3", row.AssessmentVersion);
        Assert.Equal("CISA Coordinator", row.Role);
        Assert.Equal("134c704f-9b21-4f2e-91b3-4a467353bcc0", row.Contributor);
        Assert.Equal(DateTimeOffset.Parse("2026-01-02T00:00:00Z"), row.AssessedAtUtc);
        Assert.Equal("$.metrics.ssvcV203[0]", row.EvidencePath);
        Assert.Equal(Fixture, record.PayloadJson);
        Assert.Equal("original", record.PayloadHash);
    }

    [Fact]
    public void IndependentAssessmentsAndLegacyLabels()
    {
        var record = Evidence();
        record.PayloadJson = """
            {"metrics":{"ssvcV203":[
              {"source":"A","ssvcData":{"options":[{"technicalImpact":"total"},{"automatable":"yes"},{"exploitation":"active"}]}},
              {"source":"B","ssvcData":{"options":[{"Automatable":"no","Technical Impact":"partial"},{"Exploitation":"poc"}]}}
            ]}}
            """;
        var rows = new NvdNormalizationParser().Parse(record).Rows.Cast<VulnerabilitySsvcAssessment>().ToArray();
        Assert.Equal(2, rows.Length);
        Assert.Equal(("A","active","yes","total"), (rows[0].Contributor, rows[0].Exploitation, rows[0].Automatable, rows[0].TechnicalImpact));
        Assert.Equal(("B","poc","no","partial"), (rows[1].Contributor, rows[1].Exploitation, rows[1].Automatable, rows[1].TechnicalImpact));
        Assert.Equal("$.metrics.ssvcV203[1]", rows[1].EvidencePath);
    }

    [Theory]
    [InlineData("{}", null, false)]
    [InlineData("""{"options":[]}""", null, false)]
    [InlineData("""{"options":null}""", null, false)]
    [InlineData("""{"options":"bad"}""", null, true)]
    [InlineData("""{"options":[null,3,{"exploitation":true},{"exploitation":"active"}]}""", "active", true)]
    [InlineData("""{"options":[{"exploitation":"none"},{"Exploitation":"none"}]}""", "none", true)]
    [InlineData("""{"options":[{"exploitation":"none"},{"exploitation":"active"},{"exploitation":"none"}]}""", null, true)]
    [InlineData("""{"exploitation":"active","options":[{"exploitation":"none"}]}""", null, true)]
    [InlineData("""{"exploitation":"active"}""", "active", false)]
    public void OptionalAndConflictingFields(string json, string? expected, bool warning)
    {
        var record = Evidence();
        var fields = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
        fields["role"] = "analyst";
        record.PayloadJson = $$$"""{"metrics":{"ssvcV203":[{"ssvcData":{{{fields.ToJsonString()}}}}]}}""";
        var result = new NvdNormalizationParser().Parse(record);
        var row = Assert.IsType<VulnerabilitySsvcAssessment>(Assert.Single(result.Rows));
        Assert.Equal(expected, row.Exploitation);
        Assert.Null(row.Automatable);
        Assert.Null(row.TechnicalImpact);
        Assert.Equal(warning, result.Warnings.Count > 0);
    }

    [Fact]
    public async Task RoundTripAndExistingRowsStillConflict()
    {
        await using var db = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString()).Options);
        var record = Evidence();
        var batch = new NvdNormalizationParser().Parse(record);
        db.SourceRecords.Add(record);
        db.AddRange(batch.Rows);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var stored = await db.VulnerabilitySsvcAssessments.AsNoTracking().SingleAsync();
        Assert.Equal(("none","no","partial"), (stored.Exploitation, stored.Automatable, stored.TechnicalImpact));
        var page = await new NormalizedIntelligenceRepository(db).GetSsvcAsync(new EvidenceSelection
        {
            CveId = record.ExternalRecordId, SourceRecordId = 1, SourceCode = "NVD"
        }, default);
        var dto = Assert.Single(page!.Items);
        Assert.Equal(("none","no","partial"), (dto.Exploitation, dto.Automatable, dto.TechnicalImpact));
        Assert.Equal(1, dto.Evidence.SourceRecordId);
        using var pg = new ThreatFusionDbContext(new DbContextOptionsBuilder<ThreatFusionDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=offline").Options);
        Assert.Equal(NormalizationStatus.AlreadyNormalized, NormalizationRepository.Compare(pg, batch.Rows, [stored]));
        stored.Exploitation = stored.Automatable = stored.TechnicalImpact = null;
        Assert.Equal(NormalizationStatus.Conflict, NormalizationRepository.Compare(pg, batch.Rows, [stored]));
    }
}
