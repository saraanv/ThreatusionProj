using System.Text.Json;
using ThreatusionProj.Application.Normalization;
using ThreatusionProj.Entities;

namespace ThreatusionProj.Infrastructure.Normalization;

public sealed class CisaKevNormalizationParser : EvidenceParser
{
    public override string Code => "CISA_KEV";

    private protected override void Extract(EvidenceField root, long id, List<object> rows)
    {
        var vendor = root["vendorProject"].Text();
        var product = root["product"].Text();
        if (vendor != null || product != null)
            rows.Add(new VulnerabilityAffectedProduct
            {
                SourceRecordId = id, EvidencePath = root.Path, Vendor = vendor, Product = product
            });
        foreach (var item in root["cwes"].Items(true))
            Weakness(rows, id, item, direct: true);
    }
}
