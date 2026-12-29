using System.Globalization;
using System.Text.Json;
using ThreatusionProj.Application.DTOs.Epss;
using ThreatusionProj.Application.Interfaces.Services;

namespace ThreatusionProj.Infrastructure.ExternalServices.Epss;

public class EpssClient : IEpssClient
{
    public const string Url = "https://api.first.org/data/v1/epss";
    private readonly HttpClient _http;
    private readonly ILogger<EpssClient> _logger;
    private readonly int _attempts;

    public EpssClient(HttpClient http, ILogger<EpssClient> logger, IConfiguration configuration)
    {
        _http = http;
        _logger = logger;
        _attempts = configuration.GetValue("Ingestion:Http:MaximumAttempts", 3);
    }

    public async Task<EpssObservation?> GetAsync(string cveId, DateOnly? scoreDate, CancellationToken token)
    {
        if (!EpssObservation.ValidCve(cveId)) throw new ArgumentException(nameof(cveId));
        var url = Url + "?cve=" + cveId + "&limit=1&offset=0";
        if (scoreDate.HasValue)
            url += "&date=" + scoreDate.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            using var response = await HttpRetrySender.SendAsync(_http,
                () => new HttpRequestMessage(HttpMethod.Get, url), _attempts, _logger, budget.Token,
                status => (int)status is 408 or 429 or 500 or 502 or 503 or 504,
                error => error.HttpRequestError is HttpRequestError.ConnectionError or
                    HttpRequestError.NameResolutionError or HttpRequestError.ResponseEnded);
            if (!response.IsSuccessStatusCode) throw new HttpRequestException("EPSS request failed.");
            await using var stream = await response.Content.ReadAsStreamAsync(budget.Token);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: budget.Token);
            var root = document.RootElement;
            if (root.EnumerateObject().GroupBy(p => p.Name).Any(group => group.Count() > 1))
                throw new JsonException();
            var data = root.GetProperty("data");
            var count = data.GetArrayLength();
            if (root.GetProperty("status").GetString() != "OK" ||
                root.GetProperty("status-code").GetInt32() != 200 ||
                root.GetProperty("offset").GetInt32() != 0 ||
                root.GetProperty("limit").GetInt32() < 1 ||
                root.GetProperty("total").GetInt32() != count || count > 1)
                throw new JsonException();
            return count == 0 ? null : new EpssObservation(data[0], cveId, scoreDate);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new TimeoutException("EPSS request timed out.");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or
            KeyNotFoundException or FormatException)
        {
            throw new HttpRequestException("Invalid EPSS response.");
        }
    }
}
