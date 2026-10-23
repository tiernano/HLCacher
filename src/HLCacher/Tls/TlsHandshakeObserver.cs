using System.Buffers.Binary;
using System.Net.Security;

namespace HLCacher.Tls;

/// <summary>What a ClientHello says: the server name, and what the client offers.</summary>
public sealed record ClientHelloInfo(
    string? ServerName,
    IReadOnlyList<string> Alpn,
    IReadOnlyList<string> Versions,
    int CipherSuiteCount,
    bool EncryptedClientHello);

/// <summary>What a ServerHello says: the negotiated version, cipher suite and (TLS 1.2 only) ALPN.</summary>
public sealed record ServerHelloInfo(string Version, string CipherSuite, string? Alpn);

/// <summary>
/// Watches one direction of a tunnelled connection and parses the plaintext start of the TLS handshake:
/// the ClientHello from the client, or the ServerHello (and, for TLS 1.2 and older, the server's
/// certificate chain) from the server. It only reads copies of the bytes, never changes or holds them up,
/// and stops looking once it has what it can see or the handshake turns encrypted.
/// </summary>
public sealed class TlsHandshakeObserver
{
    private const int MaxBufferedBytes = 64 * 1024;

    private const byte RecordHandshake = 22;

    private const byte HandshakeClientHello = 1;
    private const byte HandshakeServerHello = 2;
    private const byte HandshakeCertificate = 11;

    private readonly bool _fromServer;
    private readonly MemoryStream _records = new();
    private readonly MemoryStream _handshake = new();
    private int _recordsConsumed;
    private int _handshakeConsumed;

    public TlsHandshakeObserver(bool fromServer) => _fromServer = fromServer;

    /// <summary>True once the observer has seen all it is going to (or decided the stream isn't TLS).</summary>
    public bool Done { get; private set; }

    /// <summary>False if the first byte wasn't a TLS handshake record; null until the first byte arrives.</summary>
    public bool? IsTls { get; private set; }

    public ClientHelloInfo? ClientHello { get; private set; }

    public ServerHelloInfo? ServerHello { get; private set; }

    /// <summary>DER certificates from a TLS 1.2 (or older) Certificate message, leaf first. Empty for TLS 1.3.</summary>
    public IReadOnlyList<byte[]> Certificates { get; private set; } = [];

    public void Feed(ReadOnlySpan<byte> data)
    {
        if (Done || data.IsEmpty)
        {
            return;
        }

        if (IsTls is null)
        {
            IsTls = data[0] == RecordHandshake;
            if (IsTls == false)
            {
                Finish();
                return;
            }
        }

        if (_records.Length + data.Length > MaxBufferedBytes)
        {
            Finish();
            return;
        }

        _records.Write(data);
        try
        {
            ParseRecords();
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException or FormatException)
        {
            // Malformed or something we don't understand: stop looking, keep whatever was parsed.
            Finish();
        }
    }

    private void ParseRecords()
    {
        var buffer = _records.GetBuffer().AsSpan(0, (int)_records.Length);
        while (!Done && buffer.Length - _recordsConsumed >= 5)
        {
            var record = buffer[_recordsConsumed..];
            var type = record[0];
            var length = BinaryPrimitives.ReadUInt16BigEndian(record[3..]);
            if (record.Length < 5 + length)
            {
                return;
            }

            _recordsConsumed += 5 + length;
            if (type == RecordHandshake)
            {
                _handshake.Write(record.Slice(5, length));
                ParseHandshakeMessages();
            }
            else
            {
                // ChangeCipherSpec, an alert or application data: whatever follows is encrypted or over.
                Finish();
            }
        }
    }

    private void ParseHandshakeMessages()
    {
        var buffer = _handshake.GetBuffer().AsSpan(0, (int)_handshake.Length);
        while (!Done && buffer.Length - _handshakeConsumed >= 4)
        {
            var message = buffer[_handshakeConsumed..];
            var type = message[0];
            var length = (message[1] << 16) | (message[2] << 8) | message[3];
            if (message.Length < 4 + length)
            {
                return;
            }

            _handshakeConsumed += 4 + length;
            var body = message.Slice(4, length);

            if (!_fromServer)
            {
                if (type == HandshakeClientHello)
                {
                    ClientHello = ParseClientHello(body);
                }

                // The ClientHello is all the client sends in the clear that we care about.
                Finish();
                return;
            }

            if (type == HandshakeServerHello)
            {
                ServerHello = ParseServerHello(body);
                if (ServerHello.Version == "TLS 1.3")
                {
                    // The certificate and everything else follow encrypted.
                    Finish();
                    return;
                }
            }
            else if (type == HandshakeCertificate)
            {
                Certificates = ParseCertificateList(body);
                Finish();
                return;
            }
        }
    }

    private void Finish()
    {
        Done = true;
        _records.SetLength(0);
        _handshake.SetLength(0);
    }

    internal static ClientHelloInfo ParseClientHello(ReadOnlySpan<byte> body)
    {
        var reader = new SpanReader(body);
        var legacyVersion = reader.ReadUInt16();
        reader.Skip(32); // random
        reader.Skip(reader.ReadByte()); // session id
        var cipherSuitesLength = reader.ReadUInt16();
        reader.Skip(cipherSuitesLength);
        reader.Skip(reader.ReadByte()); // compression methods

        string? serverName = null;
        var alpn = new List<string>();
        var versions = new List<string>();
        var ech = false;

        if (reader.Remaining >= 2)
        {
            var extensions = new SpanReader(reader.ReadBytes(reader.ReadUInt16()));
            while (extensions.Remaining >= 4)
            {
                var type = extensions.ReadUInt16();
                var data = new SpanReader(extensions.ReadBytes(extensions.ReadUInt16()));
                switch (type)
                {
                    case 0x0000: // server_name
                        var names = new SpanReader(data.ReadBytes(data.ReadUInt16()));
                        while (names.Remaining >= 3)
                        {
                            var nameType = names.ReadByte();
                            var name = names.ReadBytes(names.ReadUInt16());
                            if (nameType == 0)
                            {
                                serverName = System.Text.Encoding.ASCII.GetString(name).ToLowerInvariant();
                            }
                        }

                        break;
                    case 0x0010: // application_layer_protocol_negotiation
                        var protocols = new SpanReader(data.ReadBytes(data.ReadUInt16()));
                        while (protocols.Remaining >= 1)
                        {
                            alpn.Add(System.Text.Encoding.ASCII.GetString(protocols.ReadBytes(protocols.ReadByte())));
                        }

                        break;
                    case 0x002b: // supported_versions
                        var list = new SpanReader(data.ReadBytes(data.ReadByte()));
                        while (list.Remaining >= 2)
                        {
                            var version = list.ReadUInt16();
                            if (!IsGrease(version))
                            {
                                versions.Add(VersionName(version));
                            }
                        }

                        break;
                    case 0xfe0d: // encrypted_client_hello
                        ech = true;
                        break;
                }
            }
        }

        if (versions.Count == 0)
        {
            versions.Add(VersionName(legacyVersion));
        }

        return new ClientHelloInfo(serverName, alpn, versions, cipherSuitesLength / 2, ech);
    }

    internal static ServerHelloInfo ParseServerHello(ReadOnlySpan<byte> body)
    {
        var reader = new SpanReader(body);
        var version = reader.ReadUInt16();
        reader.Skip(32); // random
        reader.Skip(reader.ReadByte()); // session id echo
        var cipherSuite = reader.ReadUInt16();
        reader.Skip(1); // compression method

        string? alpn = null;
        if (reader.Remaining >= 2)
        {
            var extensions = new SpanReader(reader.ReadBytes(reader.ReadUInt16()));
            while (extensions.Remaining >= 4)
            {
                var type = extensions.ReadUInt16();
                var data = new SpanReader(extensions.ReadBytes(extensions.ReadUInt16()));
                switch (type)
                {
                    case 0x002b: // supported_versions: the real version for TLS 1.3
                        version = data.ReadUInt16();
                        break;
                    case 0x0010: // ALPN (only in the clear before TLS 1.3)
                        var protocols = new SpanReader(data.ReadBytes(data.ReadUInt16()));
                        if (protocols.Remaining >= 1)
                        {
                            alpn = System.Text.Encoding.ASCII.GetString(protocols.ReadBytes(protocols.ReadByte()));
                        }

                        break;
                }
            }
        }

        return new ServerHelloInfo(VersionName(version), CipherSuiteName(cipherSuite), alpn);
    }

    internal static IReadOnlyList<byte[]> ParseCertificateList(ReadOnlySpan<byte> body)
    {
        var reader = new SpanReader(body);
        var list = new SpanReader(reader.ReadBytes(reader.ReadUInt24()));
        var certificates = new List<byte[]>();
        while (list.Remaining >= 3)
        {
            certificates.Add(list.ReadBytes(list.ReadUInt24()).ToArray());
        }

        return certificates;
    }

    public static string VersionName(int version) => version switch
    {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => $"0x{version:x4}",
    };

    public static string CipherSuiteName(int id) =>
        Enum.IsDefined(typeof(TlsCipherSuite), (ushort)id) ? ((TlsCipherSuite)(ushort)id).ToString() : $"0x{id:x4}";

    // GREASE values (RFC 8701) are random placeholders clients send to keep servers honest.
    private static bool IsGrease(int value) => (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff);

    private ref struct SpanReader(ReadOnlySpan<byte> span)
    {
        private ReadOnlySpan<byte> _span = span;

        public readonly int Remaining => _span.Length;

        public byte ReadByte()
        {
            var value = _span[0];
            _span = _span[1..];
            return value;
        }

        public ushort ReadUInt16()
        {
            var value = BinaryPrimitives.ReadUInt16BigEndian(_span);
            _span = _span[2..];
            return value;
        }

        public int ReadUInt24()
        {
            var value = (_span[0] << 16) | (_span[1] << 8) | _span[2];
            _span = _span[3..];
            return value;
        }

        public ReadOnlySpan<byte> ReadBytes(int length)
        {
            var value = _span[..length];
            _span = _span[length..];
            return value;
        }

        public void Skip(int length) => _span = _span[length..];
    }
}
