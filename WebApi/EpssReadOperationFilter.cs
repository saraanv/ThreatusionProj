using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;
using ThreatusionProj.Application.DTOs.Intelligence;
using ThreatusionProj.Controllers;

namespace ThreatusionProj.WebApi;

public sealed class EpssReadOperationFilter : IOperationFilter
{
    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        if (context.MethodInfo.DeclaringType == typeof(IntelligenceController) &&
            context.MethodInfo.Name == nameof(IntelligenceController.GetIntelligence))
        {
            // Wrap the reference so nullability applies only to this use of ProvenanceDto.
            var schema = context.SchemaRepository.Schemas[nameof(VulnerabilityIntelligenceDto)];
            var evidence = schema.Properties["epssEvidence"];
            if (evidence.Reference != null)
                schema.Properties["epssEvidence"] = new OpenApiSchema { Nullable = true, AllOf = [evidence] };
            operation.Description = "Includes EPSS-only CVEs. epssObservationCount counts all consistent normalized " +
                "observations, including corrections. Latest uses descending score date, retrieval time and evidence ID. " +
                "epssEvidence identifies that source record. Without a score, epssAvailable is false, count is zero " +
                "and score, percentile, date and provenance are null. Raw evidence still contributes to availableSources.";
            return;
        }
        if (context.MethodInfo.DeclaringType != typeof(EpssReadController)) return;
        operation.Summary = context.MethodInfo.Name switch
        {
            nameof(EpssReadController.History) => "Page EPSS history including same-day corrections by default",
            nameof(EpssReadController.Evidence) => "Read one EPSS observation and its stored payload hash by evidence ID",
            _ => "Read the latest EPSS observation for a CVE"
        };
        operation.Description = "Local Development only. Latest uses descending score date, retrieval time and source record ID. " +
            "IsLatestObservation always compares the full CVE history. Only evidence lookup returns payloadHash. " +
            "EPSS is a 30-day probability and percentile is relative rank, both on a 0 to 1 scale.";
        foreach (var parameter in operation.Parameters)
        {
            parameter.Description = parameter.Name switch
            {
                "id" => "Positive SourceRecordId.",
                "cveId" => "CVE identifier such as CVE-2021-44228.",
                "fromDate" => "Inclusive first score date (yyyy-MM-dd).",
                "toDate" => "Inclusive last score date (yyyy-MM-dd).",
                "latestPerDate" => "Default false. True keeps the latest retrieval per score date before paging, breaking ties by higher source record ID.",
                "pageNumber" => "One-based page, default 1.",
                "pageSize" => "Observations per page, 1 to 100, default 20.",
                _ => parameter.Description
            };
        }
    }
}
