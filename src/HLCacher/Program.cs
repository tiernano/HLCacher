using System.Net;
using System.Text.Json.Serialization;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Configuration;
using HLCacher.Pac;
using HLCacher.Proxy;
using HLCacher.Storage;
using HLCacher.Tls;
using HLCacher.Upstreams;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<HLCacherOptions>(builder.Configuration.GetSection(HLCacherOptions.SectionName));
var options = builder.Configuration.GetSection(HLCacherOptions.SectionName).Get<HLCacherOptions>() ?? new HLCacherOptions();

builder.WebHost.ConfigureKestrel(kestrel =>
{
    // Proxied uploads can be any size.
    kestrel.Limits.MaxRequestBodySize = null;

    kestrel.ListenAnyIP(options.ProxyPort, listen =>
    {
        listen.Protocols = HttpProtocols.Http1;
        listen.Use(next =>
        {
            var tunnel = listen.ApplicationServices.GetRequiredService<ConnectTunnel>();
            return connection => tunnel.HandleAsync(connection, next);
        });
    });

    kestrel.ListenAnyIP(options.WebPort);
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
builder.Services.AddSingleton<CertificateProbe>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<CertificateProbe>());

// The forward proxy relays redirects to the client; pull-through clients follow them so the final
// object is cached under the original URL. No client decompresses: bytes are stored and served as sent.
builder.Services.AddHttpClient(ForwardProxyMiddleware.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(followRedirects: false));
builder.Services.AddHttpClient(RegistryClient.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(followRedirects: true));
builder.Services.AddHttpClient(GitHubEndpoints.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(followRedirects: true));

var app = builder.Build();

// Everything arriving on the proxy port is proxy traffic; nothing else in the pipeline sees it.
app.MapWhen(
    context => context.Connection.LocalPort == options.ProxyPort,
    proxy => proxy.UseMiddleware<ForwardProxyMiddleware>());

app.UseDefaultFiles();
app.UseStaticFiles(new StaticFileOptions
{
    // Make browsers revalidate (a cheap 304) instead of guessing a cache lifetime, so a new build's pages and
    // scripts are never mixed with an older build's cached ones.
    OnPrepareResponse = static file => file.Context.Response.Headers.CacheControl = "no-cache",
});

app.MapGet("/healthz", () => Results.Ok(new { status = "ok" }));
app.MapDashboardApi();
app.MapSettingsApi();
app.MapRegistryMirror();
app.MapGitHubMirror();
app.MapPac();
app.MapTlsApi();

app.Logger.LogInformation(
    "HLCacher proxy on :{ProxyPort}, web on :{WebPort}, data in {DataPath}",
    options.ProxyPort,
    options.WebPort,
    Path.GetFullPath(options.DataPath));

app.Run();

static SocketsHttpHandler CreateHandler(bool followRedirects) => new()
{
    AllowAutoRedirect = followRedirects,
    AutomaticDecompression = DecompressionMethods.None,
    UseCookies = false,
    PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    ConnectTimeout = TimeSpan.FromSeconds(15),
};

public partial class Program;
