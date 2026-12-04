using System.Text.Json;

namespace ThreatusionProj.Models;

public class NvdCveRecord
{
    public string? CveId { get; set; }

    public string? Published { get; set; }

    public JsonElement RawJson { get; set; }
}