using ThreatusionProj.Entities;
using ThreatusionProj.Infrastructure.Normalization;

namespace ThreatusionProj.Tests;

public class NormalizationParserTests
{
    internal const string Fixture = """
    {
      "lastModified":"2026-01-01T04:00:00+04:00",
      "metrics":{
        "cvssMetricV2":[{"baseSeverity":"HIGH","cvssData":{"accessVector":"NETWORK"}}],
        "cvssMetricV30":[{"cvssData":{"baseScore":0}}],
        "cvssMetricV31":[{"source":"A","type":"Primary","cvssData":{"baseScore":8.1}},
                         {"source":"B","type":"Secondary","cvssData":{"baseScore":4}}],
        "cvssMetricV40":[{"cvssData":{"vulnConfidentialityImpact":"HIGH","safety":"PRESENT"}}],
        "ssvcV203":[{"source":"X","ssvcData":{"version":"2.0.3","options":[{"Exploitation":"active"},{"Technical Impact":"total"}]}}]
      },
      "weaknesses":[{"description":[{"value":"CWE-79"},{"value":"CWE-20"},{"value":"NVD-CWE-noinfo"},{"value":"NVD-CWE-Other"}]}],
      "references":[{"url":"https://example.org","tags":["Patch"]},{"url":"https://example.org","tags":["Patch","Exploit"]},{"url":"https://example.org","source":"B"}],
      "configurations":[{"operator":"AND","nodes":[{"children":[{"negate":true,"cpeMatch":[
        {"criteria":"cpe:2.3:a:acme\\:inc:tool:*:*:*:*:*:*:*:*","vulnerable":false,"versionStartIncluding":"1","versionEndExcluding":"2"}]}]}]}],
      "affected":[{"source":"X","affectedData":[{"product":"tool","versions":[{"version":"alpha","lessThan":"beta","changes":[{"at":"a2","status":"unknown"}]}]}]}],
      "cveTags":[{"sourceIdentifier":"X","tags":["disputed"]}]
    }
    """;

    private static List<object> Parse()
    {
        var result = new NvdNormalizationParser().Parse(new SourceRecord { Id = 42, PayloadJson = Fixture });
        Assert.Empty(result.Warnings);
        return result.Rows;
    }

    [Fact]
    public void AssessmentsRemainIndependent()
    {
        var rows = Parse();
        var scores = rows.OfType<VulnerabilityCvssMetric>().ToArray();
        Assert.Equal(5, scores.Length);
        Assert.Equal("HIGH", scores[0].BaseSeverity);
        Assert.Null(scores[0].BaseScore);
        Assert.Equal(0m, scores[1].BaseScore);
        Assert.Equal(8.1m, scores[2].BaseScore);
        Assert.Equal("B", scores[3].Contributor);
        Assert.Equal("Secondary", scores[3].MetricType);
        Assert.Equal("HIGH", scores[4].VulnerableSystemConfidentialityImpact);
        Assert.Contains("PRESENT", scores[4].SupplementalMetrics);
        Assert.Equal("active", rows.OfType<VulnerabilitySsvcAssessment>().Single().Exploitation);
        Assert.Equal(0, rows.OfType<VulnerabilitySnapshotMetadata>().Single().LastModifiedUtc!.Value.Hour);
        Assert.Equal("X", rows.OfType<VulnerabilityCveTag>().Single().Contributor);
    }

    [Fact]
    public void TagsAndWeaknesses()
    {
        var rows = Parse();
        Assert.Equal(new string?[] { "CWE-79", "CWE-20", null, null },
            rows.OfType<VulnerabilityWeakness>().Select(x => x.CweId));
        Assert.Equal(2, rows.OfType<VulnerabilityReference>().Count());
        Assert.Equal(2, rows.OfType<VulnerabilityReferenceTag>().Count());
    }

    [Fact]
    public void TreeAndProductRanges()
    {
        var rows = Parse();
        var match = rows.OfType<VulnerabilityCpeMatch>().Single();
        Assert.Equal("acme:inc", match.Vendor);
        Assert.False(match.Vulnerable);
        Assert.Equal("1", match.VersionStartIncluding);
        Assert.Equal("2", match.VersionEndExcluding);
        Assert.Same(match.ConfigurationNode.Configuration, match.ConfigurationNode.ParentNode!.Configuration);
        Assert.True(match.ConfigurationNode.Negate);
        var change = rows.OfType<VulnerabilityAffectedVersionChange>().Single();
        Assert.Equal("beta", change.AffectedVersion.LessThan);
        Assert.Equal("unknown", change.Status);
        Assert.Equal("$.affected[0].affectedData[0].versions[0].changes[0]", change.EvidencePath);
        Assert.Equal(change.EvidencePath, Parse().OfType<VulnerabilityAffectedVersionChange>().Single().EvidencePath);
    }

    [Fact]
    public void MissingSectionsAndInvalidFieldsRetainValidNeighbors()
    {
        var result = new NvdNormalizationParser().Parse(new SourceRecord
        {
            Id = 1, PayloadJson = """
            {"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":1e-100,"impactScore":-1}}],
            "ssvcV203":[{}]},"affected":[{"affectedData":[{}]}],"weaknesses":null,
            "references":[],"configurations":[{"nodes":[{"cpeMatch":[{"criteria":"bad"}]}]}]}
            """
        });
        var score = result.Rows.OfType<VulnerabilityCvssMetric>().Single();
        Assert.Null(score.BaseScore);
        Assert.Null(score.ImpactScore);
        Assert.Empty(result.Rows.OfType<VulnerabilitySsvcAssessment>());
        Assert.Empty(result.Rows.OfType<VulnerabilityAffectedProduct>());
        Assert.Equal("bad", result.Rows.OfType<VulnerabilityCpeMatch>().Single().Criteria);
        Assert.Equal(5, result.Warnings.Count);
    }

    [Fact]
    public void KevHasNoInventedVersions()
    {
        var result = new CisaKevNormalizationParser().Parse(new SourceRecord
        {
            Id = 3, PayloadJson = """{"vendorProject":"X","product":"P","cwes":["CWE-22"]}"""
        });
        Assert.Equal(2, result.Rows.Count);
        Assert.Equal(3, result.Rows.OfType<VulnerabilityAffectedProduct>().Single().SourceRecordId);
        Assert.Equal("CWE-22", result.Rows.OfType<VulnerabilityWeakness>().Single().CweId);
    }
}
