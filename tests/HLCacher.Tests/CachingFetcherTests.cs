using System.IO.Pipelines;
using System.Net;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Caching.Blobs;
using HLCacher.Configuration;
using HLCacher.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace HLCacher.Tests;

public sealed class CachingFetcherTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "hlcacher-tests-" + Guid.NewGuid().ToString("N"));
    private readonly CachingFetcher _fetcher;

    public CachingFetcherTests()
    {
        var db = new Database(Path.Combine(_root, "test.db"));
        var options = Options.Create(new HLCacherOptions());
        _fetcher = new CachingFetcher(
            new CacheStore(db, new LocalBlobStore(Path.Combine(_root, "cache")), TimeProvider.System),
            new RequestLogger(db, options, TimeProvider.System, NullLogger<RequestLogger>.Instance),
            new CacheSettingsStore(db, options),
            TimeProvider.System,
            NullLogger<CachingFetcher>.Instance)
        {
            UpstreamIdleTimeout = TimeSpan.FromMilliseconds(200),
        };
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    [Fact]
    public async Task Stalled_upstream_body_fails_and_frees_the_url()
    {
        var stalled = new Pipe();
        await stalled.Writer.WriteAsync("par"u8.ToArray());
        var first = await ServeAsync(stalled.Reader.AsStream()).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(StatusCodes.Status502BadGateway, first.Response.StatusCode);

        var second = await ServeAsync(new MemoryStream("whole"u8.ToArray())).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(StatusCodes.Status200OK, second.Response.StatusCode);
        Assert.Equal("whole", Body(second));
    }

    [Fact]
    public async Task Upstream_reset_mid_body_is_a_logged_502_not_an_exception()
    {
        var reset = new Pipe();
        await reset.Writer.WriteAsync("par"u8.ToArray());
        await reset.Writer.CompleteAsync(new IOException("connection reset"));

        var context = await ServeAsync(reset.Reader.AsStream());

        Assert.Equal(StatusCodes.Status502BadGateway, context.Response.StatusCode);
    }

    private async Task<HttpContext> ServeAsync(Stream upstreamBody)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Response.Body = new MemoryStream();
        var url = new Uri("http://example.com/file.bin");
        var request = new UpstreamRequest(
            "GET " + url,
            url,
            new CacheRule(TrafficCategory.Generic, CacheMode.Immutable, TimeSpan.FromDays(1)),
            Sources.Proxy,
            (method, _) => new HttpRequestMessage(method, url),
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(upstreamBody) }));
        await _fetcher.ServeAsync(context, request);
        return context;
    }

    private static string Body(HttpContext context) =>
        System.Text.Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
}
