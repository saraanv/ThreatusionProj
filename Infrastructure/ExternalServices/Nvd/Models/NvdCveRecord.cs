using System.Text.Json;

namespace ThreatusionProj.Infrastructure.ExternalServices.Nvd.Models;

public class NvdCveRecord
{
    public string? CveId { get; set; }

    public string? Published { get; set; }

    public JsonElement RawJson { get; set; }
}
