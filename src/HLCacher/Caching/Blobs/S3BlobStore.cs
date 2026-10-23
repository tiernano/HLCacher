using System.Net;
using Amazon.Runtime;
using Amazon.S3;
using Amazon.S3.Model;

namespace HLCacher.Caching.Blobs;

public sealed record S3BlobStoreOptions(
    string Endpoint,
    string Bucket,
    string Region,
    string AccessKey,
    string SecretKey,
    string Prefix,
    bool ForcePathStyle,
    int PartSizeMb);

/// <summary>
/// Blobs as objects in an S3-compatible bucket (Garage, MinIO, AWS...). Large bodies are streamed up as a
/// multipart upload while they download, and reads use ranged GETs so clients can seek without fetching the
/// whole object. An object only appears in the bucket once its upload completes.
/// </summary>
public sealed class S3BlobStore : IBlobStore
{
    public const string KindName = "s3";

    /// <summary>S3's smallest allowed part, except for the last one.</summary>
    public const int MinPartSizeMb = 5;

    public const int MaxPartSizeMb = 1024;

    private const string CheckObjectName = ".hlcacher-check";

    private readonly AmazonS3Client _client;
    private readonly S3BlobStoreOptions _options;
    private readonly string _prefix;
    private readonly int _partSize;

    public S3BlobStore(S3BlobStoreOptions options)
    {
        _options = options;
        _prefix = NormalizePrefix(options.Prefix);
        _partSize = Math.Clamp(options.PartSizeMb, MinPartSizeMb, MaxPartSizeMb) * 1024 * 1024;

        var config = new AmazonS3Config
        {
            ServiceURL = options.Endpoint,
            ForcePathStyle = options.ForcePathStyle,
            AuthenticationRegion = string.IsNullOrWhiteSpace(options.Region) ? "us-east-1" : options.Region,

            // Newer SDKs add CRC checksums to every request by default, which some S3-compatible servers reject.
            RequestChecksumCalculation = RequestChecksumCalculation.WHEN_REQUIRED,
            ResponseChecksumValidation = ResponseChecksumValidation.WHEN_REQUIRED,
            Timeout = TimeSpan.FromMinutes(5),
            MaxErrorRetry = 2,
        };
        _client = new AmazonS3Client(new BasicAWSCredentials(options.AccessKey, options.SecretKey), config);
    }

    public string Kind => KindName;

    public string Description => $"{_options.Endpoint.TrimEnd('/')}/{_options.Bucket}/{_prefix}";

    public BlobWriter BeginWrite(string name) => new S3BlobWriter(this, name);

    public async Task<bool> ExistsAsync(string name, CancellationToken ct = default)
    {
        try
        {
            await _client.GetObjectMetadataAsync(_options.Bucket, Key(name), ct);
            return true;
        }
        catch (AmazonS3Exception ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            return false;
        }
    }

    public Task<Stream> OpenReadAsync(string name, long length, CancellationToken ct = default) =>
        Task.FromResult<Stream>(new S3ReadStream(_client, _options.Bucket, Key(name), length));

    public string? LocalPath(string name) => null;

    public async Task DeleteAsync(string name, CancellationToken ct = default)
    {
        await _client.DeleteObjectAsync(_options.Bucket, Key(name), ct);
    }

    /// <summary>Aborts multipart uploads that a previous run started and never finished, which S3 keeps (and bills) forever.</summary>
    public async Task CleanupAsync(CancellationToken ct = default)
    {
        string? keyMarker = null;
        string? uploadIdMarker = null;
        while (true)
        {
            var response = await _client.ListMultipartUploadsAsync(new ListMultipartUploadsRequest
            {
                BucketName = _options.Bucket,
                Prefix = _prefix,
                KeyMarker = keyMarker,
                UploadIdMarker = uploadIdMarker,
            }, ct);

            foreach (var upload in response.MultipartUploads ?? [])
            {
                await _client.AbortMultipartUploadAsync(_options.Bucket, upload.Key, upload.UploadId, ct);
            }

            if (response.IsTruncated != true)
            {
                return;
            }

            keyMarker = response.NextKeyMarker;
            uploadIdMarker = response.NextUploadIdMarker;
        }
    }

    /// <summary>Writes, reads back and deletes a small object, so bad settings fail before they are saved.</summary>
    public async Task CheckAsync(CancellationToken ct = default)
    {
        var body = "hlcacher"u8.ToArray();
        await _client.PutObjectAsync(new PutObjectRequest
        {
            BucketName = _options.Bucket,
            Key = Key(CheckObjectName),
            InputStream = new MemoryStream(body),
            UseChunkEncoding = false,
        }, ct);

        using (var response = await _client.GetObjectAsync(_options.Bucket, Key(CheckObjectName), ct))
        using (var copy = new MemoryStream())
        {
            await response.ResponseStream.CopyToAsync(copy, ct);
            if (!copy.ToArray().AsSpan().SequenceEqual(body))
            {
                throw new InvalidOperationException("The test object read back different bytes than were written.");
            }
        }

        await _client.DeleteObjectAsync(_options.Bucket, Key(CheckObjectName), ct);
    }

    public void Dispose() => _client.Dispose();

    public static string NormalizePrefix(string? prefix)
    {
        var trimmed = (prefix ?? "").Trim().Trim('/');
        return trimmed.Length == 0 ? "" : trimmed + "/";
    }

    private string Key(string name) => _prefix + name.Replace('\\', '/');

    /// <summary>
    /// Buffers one part at a time. Small bodies go up with a single PUT on commit; once a body outgrows a part,
    /// a multipart upload starts and each full part is sent while the next one fills.
    /// </summary>
    private sealed class S3BlobWriter : BlobWriter
    {
        private readonly S3BlobStore _store;
        private readonly string _key;
        private readonly List<PartETag> _parts = [];
        private readonly UploadStream _stream;
        private byte[] _buffer;
        private byte[]? _inFlight;
        private int _filled;
        private long _length;
        private string? _uploadId;
        private Task? _pendingPart;
        private bool _committed;

        public S3BlobWriter(S3BlobStore store, string name)
            : base(name)
        {
            _store = store;
            _key = store.Key(name);
            _buffer = new byte[store._partSize];
            _stream = new UploadStream(this);
        }

        public override Stream Stream => _stream;

        public override long Length => _length;

        public override async Task CommitAsync(CancellationToken ct = default)
        {
            var client = _store._client;
            var bucket = _store._options.Bucket;
            if (_uploadId is null)
            {
                await client.PutObjectAsync(new PutObjectRequest
                {
                    BucketName = bucket,
                    Key = _key,
                    InputStream = new MemoryStream(_buffer, 0, _filled, writable: false),
                    UseChunkEncoding = false,
                }, ct);
            }
            else
            {
                if (_filled > 0)
                {
                    await FlushPartAsync(ct);
                }

                if (_pendingPart is not null)
                {
                    await _pendingPart;
                }

                await client.CompleteMultipartUploadAsync(new CompleteMultipartUploadRequest
                {
                    BucketName = bucket,
                    Key = _key,
                    UploadId = _uploadId,
                    PartETags = _parts.OrderBy(p => p.PartNumber).ToList(),
                }, ct);
            }

            _committed = true;
        }

        public override async ValueTask DisposeAsync()
        {
            if (_pendingPart is not null)
            {
                try
                {
                    await _pendingPart;
                }
                catch
                {
                    // Aborting below either way.
                }
            }

            if (!_committed && _uploadId is not null)
            {
                try
                {
                    await _store._client.AbortMultipartUploadAsync(_store._options.Bucket, _key, _uploadId);
                }
                catch (AmazonServiceException)
                {
                    // CleanupAsync catches it on the next start.
                }
            }
        }

        private async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken ct)
        {
            while (!data.IsEmpty)
            {
                var take = Math.Min(data.Length, _buffer.Length - _filled);
                data[..take].CopyTo(_buffer.AsMemory(_filled));
                _filled += take;
                _length += take;
                data = data[take..];

                if (_filled == _buffer.Length)
                {
                    await FlushPartAsync(ct);
                }
            }
        }

        private async Task FlushPartAsync(CancellationToken ct)
        {
            var client = _store._client;
            var bucket = _store._options.Bucket;
            _uploadId ??= (await client.InitiateMultipartUploadAsync(bucket, _key, ct)).UploadId;

            // One part in flight while the next one fills.
            if (_pendingPart is not null)
            {
                await _pendingPart;
            }

            // The buffer the finished part used is free again; fill it while this one uploads.
            var part = _buffer;
            var size = _filled;
            var number = _parts.Count + 1;
            _parts.Add(new PartETag(number, ""));
            _buffer = _inFlight ?? new byte[part.Length];
            _inFlight = part;
            _filled = 0;

            _pendingPart = UploadPartAsync(part, size, number, ct);
        }

        private async Task UploadPartAsync(byte[] part, int size, int number, CancellationToken ct)
        {
            var response = await _store._client.UploadPartAsync(new UploadPartRequest
            {
                BucketName = _store._options.Bucket,
                Key = _key,
                UploadId = _uploadId,
                PartNumber = number,
                PartSize = size,
                InputStream = new MemoryStream(part, 0, size, writable: false),
                UseChunkEncoding = false,
            }, ct);
            _parts[number - 1] = new PartETag(number, response.ETag);
        }

        private sealed class UploadStream(S3BlobWriter writer) : Stream
        {
            public override bool CanRead => false;

            public override bool CanSeek => false;

            public override bool CanWrite => true;

            public override long Length => writer._length;

            public override long Position
            {
                get => writer._length;
                set => throw new NotSupportedException();
            }

            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
                writer.WriteAsync(buffer, cancellationToken);

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                writer.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            public override void Write(byte[] buffer, int offset, int count) =>
                writer.WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

            public override void Flush()
            {
            }

            public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();
        }
    }
}
