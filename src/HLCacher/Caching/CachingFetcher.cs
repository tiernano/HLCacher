using System.Buffers;
using System.Diagnostics;
using System.Net;
using HLCacher.Analytics;
using HLCacher.Proxy;
using HLCacher.Tls;
using Microsoft.Net.Http.Headers;

namespace HLCacher.Caching;

/// <summary>
/// Describes one upstream object: how to identify it in the cache and how to fetch it.
/// </summary>
/// <param name="CacheKey">Stable identity of the object; requests with the same key share one cache entry.</param>
/// <param name="Url">The upstream URL, used for logging and display.</param>
/// <param name="Rule">How the object may be cached.</param>
/// <param name="Source">Which entry point the request came through (see <see cref="Sources"/>).</param>
/// <param name="CreateRequest">
/// Builds an upstream request for the given method. When the bool is true the request fills the shared
/// cache, so client-specific headers (Range, conditionals, Accept-Encoding, cookies) must be left out.
/// </param>
/// <param name="Send">Sends a request upstream, reading only the response headers.</param>
public sealed record UpstreamRequest(
    string CacheKey,
    Uri Url,
    CacheRule Rule,
    string Source,
    Func<HttpMethod, bool, HttpRequestMessage> CreateRequest,
    Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> Send);

/// <summary>
/// Serves a request from the cache, revalidates it, or fetches it upstream while writing it to the cache.
/// Shared by the forward proxy and the pull-through endpoints.
/// </summary>
public sealed class CachingFetcher
{
    private const int BufferSize = 128 * 1024;

    private readonly CacheStore _store;
    private readonly RequestLogger _requestLog;
    private readonly KeyedLock _locks = new();
    private readonly CacheSettingsStore _settings;
    private readonly TimeProvider _time;
    private readonly ILogger<CachingFetcher> _logger;

    public CachingFetcher(
        CacheStore store,
        RequestLogger requestLog,
        CacheSettingsStore settings,
        TimeProvider time,
        ILogger<CachingFetcher> logger)
    {
        _store = store;
        _requestLog = requestLog;
        _settings = settings;
        _time = time;
        _logger = logger;
    }

    public async Task ServeAsync(HttpContext context, UpstreamRequest request)
    {
        var started = Stopwatch.GetTimestamp();
        try
        {
            await ServeCoreAsync(context, request, started);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !context.RequestAborted.IsCancellationRequested)
        {
            _logger.LogDebug("Upstream request to {Url} failed: {Message}", request.Url, ex.Message);
            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                context.Response.StatusCode = StatusCodes.Status502BadGateway;
            }

            Log(context, request, StatusCodes.Status502BadGateway, CacheResults.Error, 0, 0, started, null);
        }
    }

    private async Task ServeCoreAsync(HttpContext context, UpstreamRequest request, long started)
    {
        var isGetOrHead = HttpMethods.IsGet(context.Request.Method) || HttpMethods.IsHead(context.Request.Method);
        if (request.Rule.Mode == CacheMode.Bypass || !isGetOrHead)
        {
            await PassThroughAsync(context, request, started);
            return;
        }

        var entry = await LookupAsync(request);
        if (entry is not null)
        {
            if (entry.IsFresh(_time.GetUtcNow()))
            {
                await ServeEntryAsync(context, request, entry, CacheResults.Hit, started);
                return;
            }

            if (entry.HasValidators && await TryRevalidateAsync(context, request, entry, started))
            {
                return;
            }
        }

        var hasRange = context.Request.Headers.ContainsKey(HeaderNames.Range);
        if (HttpMethods.IsHead(context.Request.Method) || hasRange)
        {
            // Don't make the client wait for a whole object it only wants part of; pass the request
            // through and fill the cache in the background so the next request is a hit.
            if (hasRange && HttpMethods.IsGet(context.Request.Method))
            {
                StartBackgroundFill(request);
            }

            await PassThroughAsync(context, request, started);
            return;
        }

        using (await _locks.AcquireAsync(request.CacheKey, context.RequestAborted))
        {
            // Another request may have filled the cache while this one waited for the lock.
            entry = await LookupAsync(request);
            if (entry is not null && entry.IsFresh(_time.GetUtcNow()))
            {
                await ServeEntryAsync(context, request, entry, CacheResults.Hit, started);
                return;
            }

            using var upstreamRequest = request.CreateRequest(HttpMethod.Get, true);
            using var response = await request.Send(upstreamRequest, CancellationToken.None);
            await StoreAndServeAsync(context, request, response, started);
        }
    }

    private async Task<bool> TryRevalidateAsync(HttpContext context, UpstreamRequest request, CacheEntry entry, long started)
    {
        using var upstreamRequest = request.CreateRequest(HttpMethod.Get, true);
        if (entry.ETag is not null)
        {
            upstreamRequest.Headers.TryAddWithoutValidation(HeaderNames.IfNoneMatch, entry.ETag);
        }

        if (entry.LastModified is not null)
        {
            upstreamRequest.Headers.TryAddWithoutValidation(HeaderNames.IfModifiedSince, entry.LastModified);
        }

        HttpResponseMessage response;
        try
        {
            response = await request.Send(upstreamRequest, context.RequestAborted);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !context.RequestAborted.IsCancellationRequested)
        {
            // Upstream unreachable: a stale copy beats an error, which matters when the internet link is down.
            _logger.LogInformation("Serving stale {Url}: {Message}", request.Url, ex.Message);
            await ServeEntryAsync(context, request, entry, CacheResults.Stale, started);
            return true;
        }

        using var _ = response;
        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            var ttl = request.Rule.Mode == CacheMode.Standard ? CachePolicy.ShortTtl : request.Rule.Ttl;
            await _store.RefreshAsync(entry.Key, ttl);
            await ServeEntryAsync(context, request, entry, CacheResults.Revalidated, started);
            return true;
        }

        if (response.StatusCode == HttpStatusCode.OK)
        {
            using (await _locks.AcquireAsync(request.CacheKey, context.RequestAborted))
            {
                await StoreAndServeAsync(context, request, response, started);
            }

            return true;
        }

        // Anything else (an upstream error, say): fall back to the normal miss path.
        return false;
    }

    private async Task ServeEntryAsync(HttpContext context, UpstreamRequest request, CacheEntry entry, string result, long started)
    {
        HeaderUtil.ApplyStoredHeaders(entry.Headers, context.Response);
        context.Response.Headers["X-Cache"] = result;

        EntityTagHeaderValue.TryParse(entry.ETag, out var etag);
        DateTimeOffset? lastModified = DateTimeOffset.TryParse(entry.LastModified, out var lm) ? lm : null;
        var contentType = entry.ContentType ?? "application/octet-stream";
        var blobs = _store.Blobs;
        var localPath = blobs.LocalPath(entry.BlobName);
        var file = localPath is not null
            ? Results.File(localPath, contentType, lastModified: lastModified, entityTag: etag, enableRangeProcessing: true)
            : Results.Stream(
                await blobs.OpenReadAsync(entry.BlobName, entry.Size, context.RequestAborted),
                contentType,
                lastModified: lastModified,
                entityTag: etag,
                enableRangeProcessing: true);
        await file.ExecuteAsync(context);

        await _store.TouchAsync(entry.Key);
        var bytes = HttpMethods.IsHead(context.Request.Method) || context.Response.StatusCode == StatusCodes.Status304NotModified
            ? 0
            : context.Response.ContentLength ?? entry.Size;
        Log(context, request, context.Response.StatusCode, result, bytes, 0, started, entry.ContentType);
    }

    private async Task StoreAndServeAsync(HttpContext context, UpstreamRequest request, HttpResponseMessage response, long started)
    {
        var maxObjectBytes = _settings.Current.MaxObjectSizeBytes;
        var freshness = CachePolicy.Freshness(request.Rule, response, _time.GetUtcNow());
        var length = response.Content.Headers.ContentLength;
        var storable = freshness is not null && (length is null || length <= maxObjectBytes);

        HeaderUtil.CopyResponseHeaders(response, context.Response);
        context.Response.Headers["X-Cache"] = storable ? CacheResults.Miss : CacheResults.Bypass;

        await using var upstream = await response.Content.ReadAsStreamAsync(CancellationToken.None);
        var contentType = response.Content.Headers.ContentType?.ToString();
        if (!storable)
        {
            var copied = await CopyToClientAsync(upstream, context);
            Log(context, request, (int)response.StatusCode, CacheResults.Bypass, 0, copied, started, contentType);
            return;
        }

        // A cache that can't be written (disk full, S3 down) must never break the download itself, so every
        // cache operation below gives up on caching instead of throwing.
        var writer = TryBeginWrite(request);
        var clientConnected = true;
        long total = 0;
        var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            int read;
            while ((read = await upstream.ReadAsync(buffer, CancellationToken.None)) > 0)
            {
                total += read;
                if (writer is not null && total > maxObjectBytes)
                {
                    await DisposeQuietlyAsync(writer);
                    writer = null;
                }

                if (writer is not null)
                {
                    try
                    {
                        await writer.Stream.WriteAsync(buffer.AsMemory(0, read));
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning("Not caching {Url}: writing to {Store} failed: {Message}", request.Url, writer.Store.Kind, ex.Message);
                        await DisposeQuietlyAsync(writer);
                        writer = null;
                    }
                }

                if (clientConnected)
                {
                    try
                    {
                        await context.Response.Body.WriteAsync(buffer.AsMemory(0, read), context.RequestAborted);
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or IOException)
                    {
                        // Keep downloading so the cache still fills for the next client.
                        clientConnected = false;
                    }
                }

                if (writer is null && !clientConnected)
                {
                    break;
                }
            }

            var complete = length is null || total == length;
            if (writer is not null && complete)
            {
                try
                {
                    await _store.CommitAsync(
                        writer,
                        request.Url.ToString(),
                        HeaderUtil.SelectStoredHeaders(response),
                        request.Rule.Category,
                        freshness!.Value);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("Not caching {Url}: saving to {Store} failed: {Message}", request.Url, writer.Store.Kind, ex.Message);
                }
            }
            else if (!complete)
            {
                _logger.LogWarning("Not caching {Url}: received {Received} of {Expected} bytes", request.Url, total, length);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            if (writer is not null)
            {
                await DisposeQuietlyAsync(writer);
            }
        }

        Log(context, request, (int)response.StatusCode, CacheResults.Miss, 0, total, started, contentType);
    }

    private async Task<CacheEntry?> LookupAsync(UpstreamRequest request)
    {
        try
        {
            return await _store.GetAsync(request.CacheKey);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Treat an unreachable cache backend as a miss rather than failing the request.
            _logger.LogWarning("Cache lookup for {Url} failed: {Message}", request.Url, ex.Message);
            return null;
        }
    }

    private CacheWriter? TryBeginWrite(UpstreamRequest request)
    {
        try
        {
            return _store.BeginWrite(request.CacheKey);
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Not caching {Url}: {Message}", request.Url, ex.Message);
            return null;
        }
    }

    private async Task DisposeQuietlyAsync(CacheWriter writer)
    {
        try
        {
            await writer.DisposeAsync();
        }
        catch (Exception ex)
        {
            _logger.LogDebug("Discarding a cache write failed: {Message}", ex.Message);
        }
    }

    private async Task PassThroughAsync(HttpContext context, UpstreamRequest request, long started)
    {
        var method = HttpMethods.IsHead(context.Request.Method) ? HttpMethod.Head : new HttpMethod(context.Request.Method);
        using var upstreamRequest = request.CreateRequest(method, false);
        using (var response = await request.Send(upstreamRequest, context.RequestAborted))
        {
            HeaderUtil.CopyResponseHeaders(response, context.Response);
            context.Response.Headers["X-Cache"] = CacheResults.Bypass;
            await using var upstream = await response.Content.ReadAsStreamAsync(context.RequestAborted);
            long copied = 0;
            if (!HttpMethods.IsHead(context.Request.Method))
            {
                copied = await CopyToClientAsync(upstream, context);
            }

            Log(context, request, (int)response.StatusCode, CacheResults.Bypass, 0, copied, started,
                response.Content.Headers.ContentType?.ToString());
        }
    }

    private void StartBackgroundFill(UpstreamRequest request)
    {
        if (!_locks.TryAcquire(request.CacheKey, out var releaser))
        {
            return; // Already being filled.
        }

        _ = Task.Run(async () =>
        {
            using (releaser)
            {
                var started = Stopwatch.GetTimestamp();
                try
                {
                    using var upstreamRequest = request.CreateRequest(HttpMethod.Get, true);
                    using var response = await request.Send(upstreamRequest, CancellationToken.None);
                    var freshness = CachePolicy.Freshness(request.Rule, response, _time.GetUtcNow());
                    var length = response.Content.Headers.ContentLength;
                    if (freshness is null || length > _settings.Current.MaxObjectSizeBytes)
                    {
                        return;
                    }

                    await using var writer = _store.BeginWrite(request.CacheKey);
                    await using (var upstream = await response.Content.ReadAsStreamAsync())
                    {
                        await CopyLimitedAsync(upstream, writer.Stream, _settings.Current.MaxObjectSizeBytes);
                    }

                    if (length is not null && writer.Length != length)
                    {
                        return;
                    }

                    var bytes = writer.Length;
                    await _store.CommitAsync(writer, request.Url.ToString(), HeaderUtil.SelectStoredHeaders(response),
                        request.Rule.Category, freshness.Value);
                    _requestLog.Log(new RequestLogEntry(
                        _time.GetUtcNow(), request.Source, "background-fill", "GET", request.Url.Host, request.Url.ToString(),
                        (int)response.StatusCode, CacheResults.Miss, request.Rule.Category, 0, bytes,
                        (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds, response.Content.Headers.ContentType?.ToString()));
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Background fill of {Url} failed", request.Url);
                }
            }
        });
    }

    /// <summary>Copies a body of unknown length into the cache, giving up once it outgrows the size limit.</summary>
    private static async Task CopyLimitedAsync(Stream source, Stream destination, long limit)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            long total = 0;
            int read;
            while ((read = await source.ReadAsync(buffer)) > 0)
            {
                total += read;
                if (total > limit)
                {
                    throw new InvalidOperationException($"Body is larger than the {limit / 1024 / 1024} MB file size limit.");
                }

                await destination.WriteAsync(buffer.AsMemory(0, read));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<long> CopyToClientAsync(Stream upstream, HttpContext context)
    {
        long total = 0;
        var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            int read;
            while ((read = await upstream.ReadAsync(buffer, context.RequestAborted)) > 0)
            {
                await context.Response.Body.WriteAsync(buffer.AsMemory(0, read), context.RequestAborted);
                total += read;
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException)
        {
            // Client went away.
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        return total;
    }

    private void Log(HttpContext context, UpstreamRequest request, int status, string result, long fromCache, long fromUpstream,
        long started, string? contentType)
    {
        _requestLog.Log(new RequestLogEntry(
            _time.GetUtcNow(),
            request.Source,
            ClientIp(context),
            context.Request.Method,
            request.Url.Host,
            request.Url.ToString(),
            status,
            result,
            request.Rule.Category,
            fromCache,
            fromUpstream,
            (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            contentType,
            context.Features.Get<InterceptedTls>()?.Upstream,
            context.Items[ForwardProxyMiddleware.DeviceItem] as string));
    }

    public static string? ClientIp(HttpContext context)
    {
        var ip = context.Connection.RemoteIpAddress;
        return ip is { IsIPv4MappedToIPv6: true } ? ip.MapToIPv4().ToString() : ip?.ToString();
    }
}
