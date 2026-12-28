using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;
using ThreatusionProj.Controllers;

namespace ThreatusionProj.WebApi;

public sealed class NormalizedReadOperationFilter : IOperationFilter
{
    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        if (context.MethodInfo.DeclaringType != typeof(NormalizedIntelligenceController)) return;
        var name = context.MethodInfo.Name;
        operation.Summary = name switch
        {
            nameof(NormalizedIntelligenceController.Cvss) => "Read CVSS assessments by version and contributor",
            nameof(NormalizedIntelligenceController.Weaknesses) => "Read original weakness descriptions and optional CWE identifiers",
            nameof(NormalizedIntelligenceController.References) => "Read original URLs with their reference tags",
            nameof(NormalizedIntelligenceController.AffectedProducts) => "Read product declarations with version ranges and changes",
            nameof(NormalizedIntelligenceController.Configurations) => "Read applicability trees including non-vulnerable conditions",
            nameof(NormalizedIntelligenceController.Tags) => "Read attributed CVE tags",
            nameof(NormalizedIntelligenceController.Ssvc) => "Read SSVC assessments",
            nameof(NormalizedIntelligenceController.Snapshots) => "List snapshot history including evidence without normalized rows",
            nameof(NormalizedIntelligenceController.Overview) => "Summarize provider coverage and all 13 normalized categories",
            nameof(NormalizedIntelligenceController.Details) => "Read all normalized categories for exactly one evidence snapshot",
            _ => name
        };
        var detail = name == nameof(NormalizedIntelligenceController.Details);
        var overview = name == nameof(NormalizedIntelligenceController.Overview);
        var history = name == nameof(NormalizedIntelligenceController.Snapshots);
        operation.Description = "Local Development only. Evidence includes sourceRecordId, sourceCode, sourceName, externalRecordId and retrievedAtUtc. Missing rows do not prove absence in the source. ";
        if (!detail)
            operation.Description += "Latest means newest raw snapshot per provider, ties by higher ID. No fallback. Explicit sourceRecordId overrides latestOnly and must match the CVE and source. ";
        operation.Description += detail ? "Synthetic response excerpt: `{\"cvss\":[],\"references\":[]}`"
            : overview ? "Totals span all evidence. Coverage counts use selected snapshots. Synthetic response excerpt: `{\"selectedWithRows\":0}`"
            : "Top-level pagination preserves children. Synthetic response example: `{\"pageNumber\":1,\"pageSize\":20,\"totalCount\":0,\"items\":[]}`";
        foreach (var parameter in operation.Parameters)
        {
            parameter.Description = parameter.Name switch
            {
                "pageNumber" => "One-based page, default 1.",
                "pageSize" => "Root rows per page, 1–100, default 20.",
                "sourceCode" => "Optional provider code, e.g. NVD or CISA_KEV.",
                "sourceRecordId" => "Exact positive evidence ID, overrides latestOnly.",
                "latestOnly" => history ? "Default false. Include history." : "Default true. Set false for history.",
                "id" => "Positive evidence ID.",
                _ => "CVE identifier, e.g. CVE-2026-104931."
            };
        }
    }
}
