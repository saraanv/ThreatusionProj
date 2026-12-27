using System.Net;
using System.Text;

namespace ThreatusionProj.Tests;

public class SyntheticCisaHttpHandler : HttpMessageHandler
{
    public int Requests { get; private set; }
    public string Body { get; set; } = string.Empty;
    public HttpStatusCode StatusCode { get; set; } = HttpStatusCode.OK;
    public bool Timeout { get; set; }
    public CancellationTokenSource? CancelSource { get; set; }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        Requests++;
        if (CancelSource is not null)
        {
            CancelSource.Cancel();
            throw new OperationCanceledException();
        }
        if (Timeout) throw new OperationCanceledException();
        return Task.FromResult(new HttpResponseMessage(StatusCode)
        {
            Content = new StringContent(Body, Encoding.UTF8, "application/json")
        });
    }
}
