using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;
using ThreatusionProj.Controllers;

namespace ThreatusionProj.WebApi;

public sealed class NormalizationOperationFilter : IOperationFilter
{
    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        if (context.MethodInfo.DeclaringType != typeof(NormalizationController)) return;
        operation.Description = context.MethodInfo.Name == nameof(NormalizationController.Normalize)
            ? "Local Development only. Normalize a stored snapshot. Example: POST /api/normalization/evidence/1"
            : """
              Local Development only. One sequential page, limit 1–50 (default 1), cursor starts at 0.

              `POST /api/normalization/backfill?sourceCode=NVD&afterSourceRecordId=0&limit=5`

              `POST /api/normalization/backfill?sourceCode=CISA_KEV&afterSourceRecordId=0&limit=1`

              When hasMoreResults is true, reuse the provider and set afterSourceRecordId to lastProcessedSourceRecordId.
              Keep the old cursor if null or disconnected. Inspect timedOut and retry failed IDs individually.
              """;
    }
}
