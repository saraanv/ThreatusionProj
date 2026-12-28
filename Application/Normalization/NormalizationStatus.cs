using ThreatusionProj.Entities;

namespace ThreatusionProj.Application.Normalization;

[System.Text.Json.Serialization.JsonConverter(typeof(System.Text.Json.Serialization.JsonStringEnumConverter<NormalizationStatus>))]
public enum NormalizationStatus
{
    Failed, UnsupportedProvider, NoData, Committed, AlreadyNormalized, Conflict, DigestCollision
}
