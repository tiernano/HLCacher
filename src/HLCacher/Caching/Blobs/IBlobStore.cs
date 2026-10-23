namespace HLCacher.Caching.Blobs;

/// <summary>
/// Where cached bodies live. The cache index (SQLite) is the source of truth for what is cached; a blob store
/// only holds bytes under a name the index chooses.
/// </summary>
public interface IBlobStore : IDisposable
{
    /// <summary>Short name shown on the dashboard, e.g. "local" or "s3".</summary>
    string Kind { get; }

    /// <summary>Human readable location, e.g. a folder or bucket URL.</summary>
    string Description { get; }

    /// <summary>
    /// Starts writing a blob. Nothing is visible under the name until <see cref="BlobWriter.CommitAsync"/>;
    /// disposing an uncommitted writer discards what was written.
    /// </summary>
    BlobWriter BeginWrite(string name);

    Task<bool> ExistsAsync(string name, CancellationToken ct = default);

    /// <summary>Opens a seekable, read-only stream over a blob of the given length.</summary>
    Task<Stream> OpenReadAsync(string name, long length, CancellationToken ct = default);

    /// <summary>A file path for the blob when it lives on local disk, so it can be served with sendfile.</summary>
    string? LocalPath(string name);

    Task DeleteAsync(string name, CancellationToken ct = default);

    /// <summary>Removes leftovers of writes interrupted by a previous run.</summary>
    Task CleanupAsync(CancellationToken ct = default);
}

/// <summary>A blob being written.</summary>
public abstract class BlobWriter : IAsyncDisposable
{
    protected BlobWriter(string name)
    {
        Name = name;
    }

    public string Name { get; }

    /// <summary>Write-only stream for the body.</summary>
    public abstract Stream Stream { get; }

    /// <summary>Bytes written so far.</summary>
    public abstract long Length { get; }

    /// <summary>Makes the blob visible under <see cref="Name"/>, replacing any blob already there.</summary>
    public abstract Task CommitAsync(CancellationToken ct = default);

    public abstract ValueTask DisposeAsync();
}
