using System.Net;
using System.Text;

namespace EntraAcl.Core.Tests;

public class AuditSinkTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("auditsink").FullName;
    private static readonly LogAnalyticsOptions Opts = new("https://dce-abc.eastus-1.ingest.monitor.azure.com", "dcr-123", "Custom-EntraAclAudit_CL");

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private sealed class Handler(Func<HttpRequestMessage, string, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(Uri Uri, string Auth, string Body)> Calls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            var body = await r.Content!.ReadAsStringAsync(ct);
            Calls.Add((r.RequestUri!, r.Headers.Authorization!.ToString(), body));
            return respond(r, body);
        }
    }

    private AuditSink Sink(Handler h, LogAnalyticsOptions? o = null) =>
        new(_dir, o ?? Opts, new HttpClient(h), _ => Task.FromResult("tok"));

    [Fact]
    public void Ingest_uri_targets_dcr_and_stream()
    {
        Assert.Equal("https://dce-abc.eastus-1.ingest.monitor.azure.com/dataCollectionRules/dcr-123/streams/Custom-EntraAclAudit_CL?api-version=2023-01-01",
            Opts.IngestUri().ToString());
    }

    [Fact]
    public void Non_https_endpoint_is_rejected() =>
        Assert.Throws<AclEditException>(() => (Opts with { Endpoint = "http://x" }).IngestUri());

    [Fact]
    public async Task Unconfigured_sink_is_disabled_and_writes_nothing()
    {
        var h = new Handler((_, _) => new HttpResponseMessage(HttpStatusCode.NoContent));
        var s = Sink(h, new("", "", ""));
        Assert.False(s.Enabled);
        s.Enqueue("{\"a\":1}", flushNow: false);
        await s.FlushAsync(default);
        Assert.Empty(h.Calls);
        Assert.False(File.Exists(Path.Combine(_dir, "audit-pending.jsonl")));
    }

    [Fact]
    public async Task Successful_upload_posts_json_array_and_clears_queue()
    {
        var h = new Handler((_, _) => new HttpResponseMessage(HttpStatusCode.NoContent));
        var s = Sink(h);
        s.Enqueue("{\"a\":1}", flushNow: false); s.Enqueue("{\"a\":2}", flushNow: false);
        await s.FlushAsync(default);
        Assert.Equal(0, s.PendingCount());
        Assert.Null(s.LastError);
        Assert.All(h.Calls, c => Assert.Equal("Bearer tok", c.Auth));
        Assert.Contains(h.Calls, c => c.Body.Contains("{\"a\":1}"));
    }

    [Fact]
    public async Task Server_error_keeps_records_queued_for_retry()
    {
        var fail = true;
        var h = new Handler((_, _) => new HttpResponseMessage(fail ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.NoContent));
        var s = Sink(h);
        s.Enqueue("{\"a\":1}", flushNow: false);
        await s.FlushAsync(default);
        Assert.Equal(1, s.PendingCount());
        Assert.Contains("503", s.LastError);
        fail = false;
        await s.FlushAsync(default);
        Assert.Equal(0, s.PendingCount());
        Assert.Null(s.LastError);
    }

    [Fact]
    public async Task Rejected_records_are_parked_so_they_do_not_block_the_queue()
    {
        var h = new Handler((_, body) => new HttpResponseMessage(body.Contains("bad") ? HttpStatusCode.BadRequest : HttpStatusCode.NoContent)
            { Content = new StringContent("schema mismatch", Encoding.UTF8) });
        var s = Sink(h);
        s.Enqueue("{\"bad\":1}", flushNow: false);
        await s.FlushAsync(default);
        Assert.Equal(0, s.PendingCount());
        Assert.Contains("rejected", s.LastError);
        Assert.Contains("bad", File.ReadAllText(Path.Combine(_dir, "audit-rejected.jsonl")));
    }

    [Fact]
    public async Task Wrong_stream_name_keeps_records_queued()
    {
        var h = new Handler((_, _) => new HttpResponseMessage(HttpStatusCode.BadRequest)
            { Content = new StringContent("{\"error\":{\"code\":\"InvalidStream\"}}", Encoding.UTF8) });
        var s = Sink(h);
        s.Enqueue("{\"a\":1}", flushNow: false);
        await s.FlushAsync(default);
        Assert.Equal(1, s.PendingCount());
        Assert.Contains("InvalidStream", s.LastError);
        Assert.False(File.Exists(Path.Combine(_dir, "audit-rejected.jsonl")));
    }

    [Fact]
    public async Task Token_failure_is_reported_and_never_thrown()
    {
        var h = new Handler((_, _) => new HttpResponseMessage(HttpStatusCode.NoContent));
        var s = new AuditSink(_dir, Opts, new HttpClient(h), _ => throw new AclEditException("Azure sign-in needed"));
        s.Enqueue("{\"a\":1}", flushNow: false);
        await s.FlushAsync(default);
        Assert.Equal(1, s.PendingCount());
        Assert.Contains("sign-in", s.LastError);
    }
}
