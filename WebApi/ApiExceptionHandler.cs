using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using ThreatusionProj.Application.Common.Exceptions;

namespace ThreatusionProj.WebApi;

public class ApiExceptionHandler : IExceptionHandler
{
    private readonly ILogger<ApiExceptionHandler> _logger;

    public ApiExceptionHandler(ILogger<ApiExceptionHandler> logger)
    {
        _logger = logger;
    }

    public async ValueTask<bool> TryHandleAsync(HttpContext context, Exception exception,
        CancellationToken cancellationToken)
    {
        var status = exception switch
        {
            ArgumentException => 400,
            HttpRequestException => 502,
            TimeoutException => 504,
            NvdConfigurationException => 500,
            DbUpdateException => 503,
            NpgsqlException => 503,
            OperationCanceledException => 499,
            _ => 500
        };
        _logger.LogError("API request failed with {ExceptionType} at {Path}",
            exception.GetType().Name, context.Request.Path);
        if (context.Response.HasStarted) return false;
        context.Response.StatusCode = status;
        await context.Response.WriteAsJsonAsync(new ProblemDetails
        {
            Status = status,
            Title = status switch
            {
                400 => "Invalid request",
                502 => "Upstream service unavailable",
                503 => "Database temporarily unavailable",
                504 => "Import timed out",
                499 => "Request cancelled",
                _ => "Request failed"
            }
        }, cancellationToken);
        return true;
    }
}
