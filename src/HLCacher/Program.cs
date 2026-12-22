using System.Net;
using System.Text.Json.Serialization;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Configuration;
using HLCacher.Devices;
using HLCacher.Pac;
using HLCacher.Proxy;
using HLCacher.Storage;
using HLCacher.Tls;
using HLCacher.Upstreams;
using HLCacher.Web;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<HLCacherOptions>(builder.Configuration.GetSection(HLCacherOptions.SectionName));
var options = builder.Configuration.GetSection(HLCacherOptions.SectionName).Get<HLCacherOptions>() ?? new HLCacherOptions();
var proxyPorts = options.Tls.ProfilePorts.Keys.Prepend(options.ProxyPort).Distinct().ToHashSet();

builder.WebHost.ConfigureKestrel(kestrel =>
{
    // Proxied uploads can be any size.
    kestrel.Limits.MaxRequestBodySize = null;

    // The proxy port, plus one listener per TLS profile port (same proxy, fixed TLS mode).
    foreach (var port in proxyPorts)
    {
        kestrel.ListenAnyIP(port, listen =>
        {
            listen.Protocols = HttpProtocols.Http1;
            listen.Use(next =>
            {
                var tunnel = listen.ApplicationServices.GetRequiredService<ConnectTunnel>();
                return connection => tunnel.HandleAsync(connection, next);
            });
        });
    }

    kestrel.ListenAnyIP(options.WebPort);

    // Kestrel only speaks HTTP/2 on endpoints it terminates TLS for itself, so decrypted CONNECTs whose client
    // picked h2 go through the HTTP pipeline of this HTTP/2-only endpoint instead. It exists for that pipeline;
    // it listens on a random loopback port and drops anything that actually connects to it.
    if (options.Tls is { Enabled: true, Http2: true })
    {
        kestrel.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = HttpProtocols.Http2;
            listen.Use(next =>
            {
                listen.ApplicationServices.GetRequiredService<Http2Pipeline>().Next = next;
                return connection =>
                {
                    connection.Abort();
                    return Task.CompletedTask;
                };
            });
        });
    }
});

builder.Services.ConfigureHttpJsonOptions(json => json.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(sp => new Database(sp.GetRequiredService<IOptions<HLCacherOptions>>().Value.DatabasePath));
builder.Services.AddSingleton<EvictionTrigger>();
builder.Services.AddSingleton<CacheSettingsStore>();
builder.Services.AddSingleton(sp => new CacheStore(
    sp.GetRequiredService<Database>(),
    sp.GetRequiredService<CacheSettingsStore>().Current
        .CreateBlobStore(sp.GetRequiredService<IOptions<HLCacherOptions>>().Value.CachePath),
    sp.GetRequiredService<TimeProvider>(),
    sp.GetRequiredService<EvictionTrigger>()));
builder.Services.AddSingleton<CacheSettingsService>();
builder.Services.AddSingleton<RequestLogger>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<RequestLogger>());
builder.Services.AddHostedService<CacheEvictionService>();
builder.Services.AddSingleton<CachingFetcher>();
builder.Services.AddSingleton<AnalyticsQueries>();
builder.Services.AddSingleton<ConnectTunnel>();
builder.Services.AddSingleton<RegistryClient>();
builder.Services.AddSingleton<BypassStore>();
builder.Services.AddSingleton<TlsStore>();
builder.Services.AddSingleton<DeviceStore>();
builder.Services.AddSingleton<TlsInterceptor>();
builder.Services.AddSingleton<PinningDetector>();
builder.Services.AddSingleton<Http2Pipeline>();
builder.Services.AddSingleton<CertificateAuthority>();
builder.Services.AddSingleton<CertificateProbe>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<CertificateProbe>());

// The forward proxy relays redirects to the client; pull-through clients follow them so the final
// object is cached under the original URL. No client decompresses: bytes are stored and served as sent.
builder.Services.AddHttpClient(ForwardProxyMiddleware.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(services => CreateHandler(followRedirects: false, services));
builder.Services.AddHttpClient(RegistryClient.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(services => CreateHandler(followRedirects: true, services));
builder.Services.AddHttpClient(GitHubEndpoints.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(services => CreateHandler(followRedirects: true, services));

var app = builder.Build();

// Everything arriving on the proxy port is proxy traffic; nothing else in the pipeline sees it.
app.MapWhen(
    context => proxyPorts.Contains(context.Connection.LocalPort),
    proxy => proxy.UseMiddleware<ForwardProxyMiddleware>());

app.UseCrossSiteGuard();
app.UseDefaultFiles();
app.UseStaticFiles(new StaticFileOptions
{
    // Make browsers revalidate (a cheap 304) instead of guessing a cache lifetime, so a new build's pages and
    // scripts are never mixed with an older build's cached ones.
    OnPrepareResponse = static file => file.Context.Response.Headers.CacheControl = "no-cache",
});

app.MapMonitoring();
app.MapDashboardApi();
app.MapSettingsApi();
app.MapRegistryMirror();
app.MapGitHubMirror();
app.MapPac();
app.MapTlsApi();
app.MapDeviceApi();

if (options.Tls.Enabled)
{
    // Create (or load) the CA at startup so its location is in the log before any client needs it.
    _ = app.Services.GetRequiredService<CertificateAuthority>().Certificate;
}

app.Logger.LogInformation(
    "HLCacher proxy on :{ProxyPorts}, web on :{WebPort}, data in {DataPath}",
    string.Join(", :", proxyPorts),
    options.WebPort,
    Path.GetFullPath(options.DataPath));

app.Run();

static SocketsHttpHandler CreateHandler(bool followRedirects, IServiceProvider services)
{
    var allowLoopback = services.GetRequiredService<IOptions<HLCacherOptions>>().Value.AllowLoopbackTargets;
    return new SocketsHttpHandler
    {
        AllowAutoRedirect = followRedirects,
        AutomaticDecompression = DecompressionMethods.None,
        UseCookies = false,
        // Connect directly, like CONNECT tunnels do. The system proxy is often HLCacher itself (a PAC file on the same
        // Mac), which loops.
        UseProxy = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        ConnectTimeout = TimeSpan.FromSeconds(15),
        // Every upstream connection (proxy, registry ns=, GitHub, redirects) gets the resolved-address loopback check.
        ConnectCallback = async (context, ct) => new System.Net.Sockets.NetworkStream(
            await ProxyTargets.ConnectAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, allowLoopback, ct), ownsSocket: true),
    };
}

public partial class Program;
