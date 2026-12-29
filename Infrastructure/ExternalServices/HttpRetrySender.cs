using System.Net;

namespace ThreatusionProj.Infrastructure.ExternalServices;

public static class HttpRetrySender
{
    public static async Task<HttpResponseMessage> SendAsync(HttpClient client,
        Func<HttpRequestMessage> createRequest, int configuredAttempts, ILogger logger,
        CancellationToken cancellationToken, Func<HttpStatusCode, bool>? retryStatus = null,
        Func<HttpRequestException, bool>? retryTransport = null)
    {
        var attempts = Math.Clamp(configuredAttempts, 1, 5);
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            try
            {
                using var request = createRequest();
                var response = await client.SendAsync(request, cancellationToken);
                var transient = retryStatus?.Invoke(response.StatusCode) ??
                    (response.StatusCode == HttpStatusCode.TooManyRequests || (int)response.StatusCode >= 500);
                if (!transient || attempt == attempts)
                {
                    if (!response.IsSuccessStatusCode)
                        logger.LogWarning("External HTTP request failed with status {StatusCode} on attempt {Attempt}",
                            (int)response.StatusCode, attempt);
                    return response;
                }
                var retryAfter = response.Headers.RetryAfter;
                var delay = retryAfter?.Delta ??
                    (retryAfter?.Date is DateTimeOffset retryDate
                        ? retryDate - DateTimeOffset.UtcNow
                        : TimeSpan.FromSeconds(Math.Pow(2, attempt)));
                if (delay < TimeSpan.Zero) delay = TimeSpan.Zero;
                logger.LogWarning("External HTTP request returned {StatusCode}; retry {Attempt} after {Delay}",
                    (int)response.StatusCode, attempt, delay);
                response.Dispose();
                await Task.Delay(delay, cancellationToken);
            }
            catch (HttpRequestException exception) when (attempt < attempts && !cancellationToken.IsCancellationRequested &&
                (retryTransport?.Invoke(exception) ?? true))
            {
                var delay = TimeSpan.FromSeconds(Math.Pow(2, attempt));
                logger.LogWarning(exception, "External HTTP transport failed; retry {Attempt} after {Delay}",
                    attempt, delay);
                await Task.Delay(delay, cancellationToken);
            }
            catch (OperationCanceledException exception) when (attempt < attempts && !cancellationToken.IsCancellationRequested)
            {
                var delay = TimeSpan.FromSeconds(Math.Pow(2, attempt));
                logger.LogWarning(exception, "External HTTP timeout; retry {Attempt} after {Delay}", attempt, delay);
                await Task.Delay(delay, cancellationToken);
            }
        }
        throw new InvalidOperationException("HTTP retry loop ended unexpectedly.");
    }
}
