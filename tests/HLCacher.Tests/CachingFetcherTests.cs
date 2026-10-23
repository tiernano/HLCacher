using System.IO.Pipelines;
using System.Net;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Caching.Blobs;
using HLCacher.Configuration;
using HLCacher.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace HLCacher.Tests;

public sealed class CachingFetcherTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "hlcacher-tests-" + Guid.NewGuid().ToString("N"));
    private static readonly CacheRule Immutable = new(TrafficCategory.Generic, CacheMode.Immutable, TimeSpan.FromDays(1));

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
            UpstreamIdleTimeout = TimeSpan.FromSeconds(1),
            FillWait = TimeSpan.FromMilliseconds(100),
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
        var first = await ServeAsync(Immutable, _ => Ok(stalled.Reader.AsStream())).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(StatusCodes.Status502BadGateway, first.Response.StatusCode);

        var second = await ServeAsync(Immutable, _ => Ok(new MemoryStream("whole"u8.ToArray()))).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(StatusCodes.Status200OK, second.Response.StatusCode);
        Assert.Equal("whole", Body(second));
    }

    [Fact]
    public async Task A_second_client_does_not_wait_for_another_clients_whole_download()
    {
        var slow = new Pipe();
        await slow.Writer.WriteAsync("first part"u8.ToArray());
        var first = ServeAsync(Immutable, _ => Ok(slow.Reader.AsStream()));
        await Task.Delay(50);

        var second = await ServeAsync(Immutable, _ => Ok(new MemoryStream("whole"u8.ToArray()))).WaitAsync(TimeSpan.FromMilliseconds(800));

        Assert.False(first.IsCompleted);
        Assert.Equal(CacheResults.Bypass, second.Response.Headers["X-Cache"]);
        Assert.Equal("whole", Body(second));
        await slow.Writer.CompleteAsync();
        await first;
    }

    [Fact]
    public async Task Upstream_reset_mid_body_is_a_logged_502_not_an_exception()
    {
        var reset = new Pipe();
        await reset.Writer.WriteAsync("par"u8.ToArray());
        await reset.Writer.CompleteAsync(new IOException("connection reset"));

        var context = await ServeAsync(Immutable, _ => Ok(reset.Reader.AsStream()));

        Assert.Equal(StatusCodes.Status502BadGateway, context.Response.StatusCode);
    }

    [Fact]
    public async Task Upstream_error_on_revalidation_serves_the_stale_copy_without_asking_twice()
    {
        var rule = new CacheRule(TrafficCategory.Generic, CacheMode.Revalidate, TimeSpan.FromMilliseconds(1));
        await ServeAsync(rule, _ =>
        {
            var response = Ok(new MemoryStream("cached"u8.ToArray()));
            response.Headers.ETag = new("\"v1\"");
            return response;
        });
        await Task.Delay(20);

        var calls = 0;
        var context = await ServeAsync(rule, request =>
        {
            calls++;
            Assert.Equal("\"v1\"", request.Headers.IfNoneMatch.Single().Tag);
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });

        Assert.Equal(1, calls);
        Assert.Equal(CacheResults.Stale, context.Response.Headers["X-Cache"]);
        Assert.Equal("cached", Body(context));
    }

    private async Task<HttpContext> ServeAsync(CacheRule rule, Func<HttpRequestMessage, HttpResponseMessage> upstream)
    {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Request.Method = "GET";
        context.Response.Body = new MemoryStream();
        var url = new Uri("http://example.com/file.bin");
        var request = new UpstreamRequest(
            "GET " + url,
            url,
            rule,
            Sources.Proxy,
            (method, _) => new HttpRequestMessage(method, url),
            (message, _) => Task.FromResult(upstream(message)));
        await _fetcher.ServeAsync(context, request);
        return context;
    }

    private static HttpResponseMessage Ok(Stream body) => new(HttpStatusCode.OK) { Content = new StreamContent(body) };

    private static string Body(HttpContext context) =>
        System.Text.Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
}
