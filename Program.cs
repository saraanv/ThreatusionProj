using System.Globalization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using ThreatusionProj.Services;

var builder = WebApplication.CreateBuilder(args);

// Register NvdClient and configure its HttpClient.
builder.Services.AddHttpClient<NvdClient>(client =>
{
    client.BaseAddress = new Uri(
        "https://services.nvd.nist.gov/rest/json/");
});

var app = builder.Build();

// Temporary endpoint to verify configuration.
app.MapGet("/api/nvd/config-test", (
    IConfiguration configuration,
    IHostEnvironment environment) =>
{
    return Results.Json(new
    {
        Environment = environment.EnvironmentName,
        ApiKeyLoaded = !string.IsNullOrWhiteSpace(
            configuration["Nvd:ApiKey"])
    });
});

app.MapGet("/api/nvd/test", async (
    string? startDate,
    string? endDate,
    int? resultsPerPage,
    NvdClient nvdClient) =>
{
    if (!DateOnly.TryParseExact(
            startDate,
            "yyyy-MM-dd",
            CultureInfo.InvariantCulture,
            DateTimeStyles.None,
            out var start))
    {
        return Results.BadRequest(new
        {
            error = "startDate must use yyyy-MM-dd format."
        });
    }

    if (!DateOnly.TryParseExact(
            endDate,
            "yyyy-MM-dd",
            CultureInfo.InvariantCulture,
            DateTimeStyles.None,
            out var end))
    {
        return Results.BadRequest(new
        {
            error = "endDate must use yyyy-MM-dd format."
        });
    }

    if (start > end)
    {
        return Results.BadRequest(new
        {
            error = "Start date cannot be after end date."
        });
    }

    var count = resultsPerPage ?? 10;

    if (count < 1 || count > 2000)
    {
        return Results.BadRequest(new
        {
            error = "resultsPerPage must be between 1 and 2000."
        });
    }

    if (end.DayNumber - start.DayNumber > 120)
    {
        return Results.BadRequest(new
        {
            error = "The date range cannot exceed 120 days."
        });
    }

    try
    {
        var result = await nvdClient.GetRecentCvesAsync(
            start,
            end,
            count);

        return Results.Content(result, "application/json");
    }
    catch (HttpRequestException ex)
    {
        return Results.Problem(
            title: "Failed to retrieve data from NVD",
            detail: ex.Message,
            statusCode: StatusCodes.Status502BadGateway);
    }
    catch (InvalidOperationException ex)
    {
        return Results.Problem(
            title: "NVD configuration error",
            detail: ex.Message,
            statusCode: StatusCodes.Status500InternalServerError);
    }
});


app.Run();