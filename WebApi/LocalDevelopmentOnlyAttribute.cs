using System.Net;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace ThreatusionProj.WebApi;

[AttributeUsage(AttributeTargets.Class)]
public sealed class LocalDevelopmentOnlyAttribute : Attribute, IResourceFilter
{
    public void OnResourceExecuting(ResourceExecutingContext context)
    {
        var http = context.HttpContext;
        var address = http.Connection.RemoteIpAddress;
        if (!http.RequestServices.GetRequiredService<IHostEnvironment>().IsDevelopment() ||
            address == null || !IPAddress.IsLoopback(address))
            context.Result = new NotFoundResult();
    }

    public void OnResourceExecuted(ResourceExecutedContext context)
    {
    }
}
