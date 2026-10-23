using System.Security.Cryptography;
using HLCacher.Caching.Blobs;

namespace HLCacher.Tests;

/// <summary>
/// Runs against a real S3-compatible server when HLCACHER_TEST_S3_ENDPOINT, _BUCKET, _ACCESS_KEY and _SECRET_KEY
/// (and optionally _REGION) are set, e.g. a local Garage or MinIO container. Without them every test returns early.
/// </summary>
public sealed class S3BlobStoreTests : IDisposable
{
    private readonly S3BlobStore? _store;

    public S3BlobStoreTests()
    {
        var endpoint = Environment.GetEnvironmentVariable("HLCACHER_TEST_S3_ENDPOINT");
        if (string.IsNullOrEmpty(endpoint))
        {
            return;
        }

        _store = new S3BlobStore(new S3BlobStoreOptions(
            endpoint,
            Environment.GetEnvironmentVariable("HLCACHER_TEST_S3_BUCKET")!,
            Environment.GetEnvironmentVariable("HLCACHER_TEST_S3_REGION") ?? "us-east-1",
            Environment.GetEnvironmentVariable("HLCACHER_TEST_S3_ACCESS_KEY")!,
            Environment.GetEnvironmentVariable("HLCACHER_TEST_S3_SECRET_KEY")!,
            "tests-" + Guid.NewGuid().ToString("N")[..8],
            ForcePathStyle: true,
            PartSizeMb: S3BlobStore.MinPartSizeMb));
    }

    [Fact]
    public async Task Check_passes()
    {
        if (_store is null)
        {
            return;
        }

        await _store.CheckAsync();
    }

    [Fact]
    public async Task Small_blob_round_trips_with_a_single_put()
    {
        if (_store is null)
        {
            return;
        }

        var body = RandomNumberGenerator.GetBytes(1000);
        await WriteAsync("aa/bb/small", body, commit: true);

        Assert.True(await _store.ExistsAsync("aa/bb/small"));
        Assert.Equal(body, await ReadAllAsync("aa/bb/small", body.Length));

        await _store.DeleteAsync("aa/bb/small");
        Assert.False(await _store.ExistsAsync("aa/bb/small"));
    }

    [Fact]
    public async Task Large_blob_round_trips_as_a_multipart_upload_and_supports_seeking()
    {
        if (_store is null)
        {
            return;
        }

        // Three and a bit parts, written in uneven chunks.
        var body = RandomNumberGenerator.GetBytes(S3BlobStore.MinPartSizeMb * 1024 * 1024 * 3 + 12345);
        await WriteAsync("cc/dd/large", body, commit: true);

        Assert.Equal(body, await ReadAllAsync("cc/dd/large", body.Length));

        await using var stream = await _store.OpenReadAsync("cc/dd/large", body.Length);
        var offset = body.Length - 5000;
        stream.Seek(offset, SeekOrigin.Begin);
        var tail = new byte[5000];
        await stream.ReadExactlyAsync(tail);
        Assert.Equal(body.AsSpan(offset).ToArray(), tail);
        Assert.Equal(0, await stream.ReadAsync(new byte[10]));

        stream.Seek(10, SeekOrigin.Begin);
        var head = new byte[10];
        await stream.ReadExactlyAsync(head);
        Assert.Equal(body.AsSpan(10, 10).ToArray(), head);

        await _store.DeleteAsync("cc/dd/large");
    }

    [Fact]
    public async Task Uncommitted_blobs_are_never_visible()
    {
        if (_store is null)
        {
            return;
        }

        await WriteAsync("ee/ff/small", new byte[100], commit: false);
        await WriteAsync("ee/ff/large", new byte[S3BlobStore.MinPartSizeMb * 1024 * 1024 + 1], commit: false);

        Assert.False(await _store.ExistsAsync("ee/ff/small"));
        Assert.False(await _store.ExistsAsync("ee/ff/large"));
        await _store.CleanupAsync();
    }

    private async Task WriteAsync(string name, byte[] body, bool commit)
    {
        await using var writer = _store!.BeginWrite(name);
        var chunk = 100_000;
        for (var i = 0; i < body.Length; i += chunk)
        {
            await writer.Stream.WriteAsync(body.AsMemory(i, Math.Min(chunk, body.Length - i)));
        }

        Assert.Equal(body.Length, writer.Length);
        if (commit)
        {
            await writer.CommitAsync();
        }
    }

    private async Task<byte[]> ReadAllAsync(string name, long length)
    {
        await using var stream = await _store!.OpenReadAsync(name, length);
        using var copy = new MemoryStream();
        await stream.CopyToAsync(copy);
        return copy.ToArray();
    }

    public void Dispose() => _store?.Dispose();
}
