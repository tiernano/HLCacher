namespace HLCacher.Caching.Blobs;

/// <summary>
/// Blobs as files under the cache folder. Bodies are written to a temp file first and moved into place on commit.
/// </summary>
public sealed class LocalBlobStore : IBlobStore
{
    public const string KindName = "local";

    private readonly string _root;
    private readonly string _tmp;

    public LocalBlobStore(string root)
    {
        _root = Path.GetFullPath(root);
        _tmp = Path.Combine(_root, "tmp");
        Directory.CreateDirectory(_tmp);
    }

    public string Kind => KindName;

    public string Description => _root;

    public string Root => _root;

    public BlobWriter BeginWrite(string name) =>
        new LocalBlobWriter(name, PathFor(name), Path.Combine(_tmp, $"{Guid.NewGuid():N}.part"));

    public Task<bool> ExistsAsync(string name, CancellationToken ct = default) => Task.FromResult(File.Exists(PathFor(name)));

    public Task<Stream> OpenReadAsync(string name, long length, CancellationToken ct = default) =>
        Task.FromResult<Stream>(new FileStream(PathFor(name), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 81920, useAsync: true));

    public string? LocalPath(string name) => PathFor(name);

    public Task DeleteAsync(string name, CancellationToken ct = default)
    {
        File.Delete(PathFor(name));
        return Task.CompletedTask;
    }

    public Task CleanupAsync(CancellationToken ct = default)
    {
        foreach (var file in Directory.EnumerateFiles(_tmp))
        {
            File.Delete(file);
        }

        return Task.CompletedTask;
    }

    /// <summary>Free space on the volume that holds the cache folder, when it can be read.</summary>
    public long? AvailableBytes()
    {
        try
        {
            return new DriveInfo(_root).AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    public void Dispose()
    {
    }

    private string PathFor(string name)
    {
        var path = Path.GetFullPath(Path.Combine(_root, name));
        if (!path.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            throw new ArgumentException($"Blob name {name} is outside the cache folder.", nameof(name));
        }

        return path;
    }

    private sealed class LocalBlobWriter : BlobWriter
    {
        private readonly string _finalPath;
        private readonly string _tempPath;
        private readonly FileStream _stream;
        private long _committedLength = -1;

        public LocalBlobWriter(string name, string finalPath, string tempPath)
            : base(name)
        {
            _finalPath = finalPath;
            _tempPath = tempPath;
            _stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        }

        public override Stream Stream => _stream;

        public override long Length => _committedLength >= 0 ? _committedLength : _stream.Length;

        public override async Task CommitAsync(CancellationToken ct = default)
        {
            await _stream.FlushAsync(ct);
            _committedLength = _stream.Length;
            await _stream.DisposeAsync();
            Directory.CreateDirectory(Path.GetDirectoryName(_finalPath)!);
            File.Move(_tempPath, _finalPath, overwrite: true);
        }

        public override async ValueTask DisposeAsync()
        {
            await _stream.DisposeAsync();
            if (File.Exists(_tempPath))
            {
                File.Delete(_tempPath);
            }
        }
    }
}
