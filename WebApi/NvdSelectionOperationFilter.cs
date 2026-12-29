using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.SwaggerGen;
using ThreatusionProj.Controllers;

namespace ThreatusionProj.WebApi;

public sealed class NvdSelectionOperationFilter : IOperationFilter
{
    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        if (context.MethodInfo.DeclaringType != typeof(NvdController) ||
            context.MethodInfo.Name is not (nameof(NvdController.Test) or nameof(NvdController.Import))) return;
        operation.Description = "Use cveId alone or supply both publication dates with optional resultsPerPage. " +
            "An empty match returns an empty preview or a zero-count import. Invalid upstream results return 502.";
        foreach (var parameter in operation.Parameters)
        {
            parameter.Description = parameter.Name switch
            {
                "cveId" => "Single CVE identifier, e.g. CVE-2021-44228. Excludes dates and pagination.",
                "startDate" or "endDate" => "Inclusive publication date in yyyy-MM-dd format for range mode.",
                "resultsPerPage" => "Range mode only, 1 to 2000, default 10.",
                _ => parameter.Description
            };
        }
    }
}
