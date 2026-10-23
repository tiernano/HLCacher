using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HLCacher.Storage;
using HLCacher.Tls;
using Microsoft.Data.Sqlite;

namespace HLCacher.Tests;

public sealed class TlsTests : IDisposable
{
    private readonly X509Certificate2 _serverCert = CreateServerCertificate("test.example");
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "hlcacher-tls-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        _serverCert.Dispose();
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public async Task Tls13_tunnel_shows_hello_details_but_not_the_certificate()
    {
        var (client, server) = await RelayHandshakeAsync(SslProtocols.Tls13);

        Assert.True(client.IsTls);
        Assert.Equal("test.example", client.ClientHello!.ServerName);
        Assert.Equal(["h2", "http/1.1"], client.ClientHello.Alpn);
        Assert.Contains("TLS 1.3", client.ClientHello.Versions);
        Assert.False(client.ClientHello.EncryptedClientHello);

        Assert.Equal("TLS 1.3", server.ServerHello!.Version);
        Assert.StartsWith("TLS_", server.ServerHello.CipherSuite);
        Assert.Null(server.ServerHello.Alpn); // encrypted in TLS 1.3
        Assert.Empty(server.Certificates);
        Assert.True(server.Done);
    }

    [Fact]
    public async Task Tls12_tunnel_shows_the_certificate_and_alpn()
    {
        var (_, server) = await RelayHandshakeAsync(SslProtocols.Tls12);

        Assert.Equal("TLS 1.2", server.ServerHello!.Version);
        Assert.Equal("h2", server.ServerHello.Alpn);
        var leaf = Assert.Single(server.Certificates);
        Assert.Equal(_serverCert.RawData, leaf);
    }

    [Fact]
    public async Task ClientHello_split_across_records_and_reads_is_parsed()
    {
        var (client, _) = await RelayHandshakeAsync(SslProtocols.Tls13, captureClient: true);
        var record = client.CapturedBytes!;

        // Re-frame the one handshake record as two records, then feed it a byte at a time.
        var length = (record[3] << 8) | record[4];
        var payload = record.AsSpan(5, length).ToArray();
        var half = payload.Length / 2;
        var split = Frame(payload[..half]).Concat(Frame(payload[half..])).ToArray();

        var observer = new TlsHandshakeObserver(fromServer: false);
        foreach (var b in split)
        {
            observer.Feed([b]);
        }

        Assert.Equal("test.example", observer.ClientHello!.ServerName);
        Assert.True(observer.Done);
    }

    [Fact]
    public void Non_tls_traffic_is_ignored()
    {
        var observer = new TlsHandshakeObserver(fromServer: false);
        observer.Feed("GET / HTTP/1.1\r\n\r\n"u8);

        Assert.False(observer.IsTls);
        Assert.True(observer.Done);
        Assert.Null(observer.ClientHello);
    }

    [Fact]
    public void Garbage_after_a_handshake_byte_stops_the_observer_without_throwing()
    {
        var observer = new TlsHandshakeObserver(fromServer: false);
        observer.Feed([22, 3, 1, 0, 9, 1, 0, 0, 5, 3, 3, 0, 0, 0]); // a ClientHello too short for its random

        Assert.True(observer.Done);
        Assert.Null(observer.ClientHello);
    }

    [Theory]
    [InlineData(true, X509ChainStatusFlags.NoError, "ok")]
    [InlineData(true, X509ChainStatusFlags.RevocationStatusUnknown, "ok")]
    [InlineData(false, X509ChainStatusFlags.NoError, "name_mismatch")]
    [InlineData(true, X509ChainStatusFlags.UntrustedRoot, "untrusted_root")]
    [InlineData(true, X509ChainStatusFlags.PartialChain, "incomplete_chain")]
    [InlineData(false, X509ChainStatusFlags.NotTimeValid | X509ChainStatusFlags.UntrustedRoot, "expired")]
    [InlineData(true, X509ChainStatusFlags.Revoked, "revoked")]
    public void Validation_reports_the_most_specific_problem(bool nameMatches, X509ChainStatusFlags flags, string expected) =>
        Assert.Equal(expected, CertificateValidation.Describe(nameMatches, flags));

    [Fact]
    public void Self_signed_tunnel_certificate_is_untrusted()
    {
        Assert.Equal("untrusted_root", CertificateValidation.Validate("test.example", [_serverCert], DateTimeOffset.UtcNow));
        Assert.Equal("name_mismatch", CertificateValidation.Validate("other.example", [_serverCert], DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Certificate_details_include_sans_key_and_fingerprint()
    {
        var details = CertificateDetails.From(_serverCert, [_serverCert]);

        Assert.Equal("CN=test.example", details.Subject);
        Assert.Contains("test.example", details.SubjectAlternativeNames);
        Assert.Equal("ECDSA P-256", details.KeyType);
        Assert.Equal(64, details.Fingerprint.Length);
        Assert.Empty(details.Chain); // the leaf itself isn't repeated in the chain
    }

    [Fact]
    public async Task Probe_records_certificate_version_and_validation()
    {
        using var listener = StartServer(SslProtocols.Tls13);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var (session, certificate) = await CertificateProbe.ProbeAsync("127.0.0.1", port, "test.example", CancellationToken.None);

        Assert.Equal("TLS 1.3", session.Version);
        Assert.Equal("untrusted_root", session.Validation);
        Assert.Equal("h2", session.Alpn);
        Assert.NotNull(session.HandshakeMs);
        Assert.Equal(CertificateDetails.FingerprintOf(_serverCert), certificate!.Fingerprint);
    }

    [Fact]
    public async Task Probe_of_a_closed_port_is_a_handshake_failure_too()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        var (session, certificate) = await CertificateProbe.ProbeAsync("127.0.0.1", port, "test.example", CancellationToken.None);

        Assert.Equal("handshake_failed", session.Validation);
        Assert.Null(certificate);
    }

    [Fact]
    public async Task Probe_of_a_non_tls_port_is_a_handshake_failure()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _ = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync();
            await socket.GetStream().WriteAsync("HTTP/1.1 400 Bad Request\r\n\r\n"u8.ToArray());
        });

        var (session, certificate) = await CertificateProbe.ProbeAsync(
            "127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "test.example", CancellationToken.None);

        Assert.Equal("handshake_failed", session.Validation);
        Assert.Null(certificate);
    }

    [Fact]
    public async Task Store_keeps_the_probed_certificate_when_a_tls13_tunnel_reports_in()
    {
        var store = new TlsStore(new Database(Path.Combine(_dir, "db.sqlite")), TimeProvider.System);
        var details = CertificateDetails.From(_serverCert, []);
        Assert.True(await store.NeedsCheckAsync("test.example", TimeSpan.FromHours(24)));

        // A TLS 1.3 tunnel first: no certificate, so it still needs a probe.
        await store.RecordAsync("test.example", new TlsSessionInfo("test.example", "TLS 1.3", "TLS_AES_128_GCM_SHA256", null, null, null, null), null, TlsSources.Tunnel);
        Assert.True(await store.NeedsCheckAsync("test.example", TimeSpan.FromHours(24)));

        await store.RecordAsync("test.example", new TlsSessionInfo("test.example", "TLS 1.3", "TLS_AES_128_GCM_SHA256", "h2", details.Fingerprint, "untrusted_root", 3), details, TlsSources.Probe);
        await store.RecordAsync("test.example", new TlsSessionInfo("test.example", "TLS 1.3", "TLS_AES_256_GCM_SHA384", null, null, null, null), null, TlsSources.Tunnel);

        Assert.False(await store.NeedsCheckAsync("test.example", TimeSpan.FromHours(24)));
        var host = await store.GetHostAsync("test.example");
        Assert.Equal(details.Fingerprint, host!.Certificate!.Fingerprint);
        Assert.Equal("untrusted_root", host.Validation);
        Assert.Equal(TlsSources.Probe, host.Source);
        Assert.Equal("TLS_AES_256_GCM_SHA384", host.CipherSuite);

        Assert.Single(await store.ListHostsAsync("invalid", 10));
        Assert.Empty(await store.ListHostsAsync("legacy", 10));
        Assert.Equal("CN=test.example", Assert.Single(await store.GetIssuersAsync(10)).Issuer);
    }

    [Fact]
    public void Existing_databases_get_the_new_request_columns()
    {
        var path = Path.Combine(_dir, "old.sqlite");
        Directory.CreateDirectory(_dir);
        using (var connection = new SqliteConnection($"Data Source={path}"))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE requests (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, source TEXT NOT NULL,
                    client_ip TEXT, method TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL, status INTEGER NOT NULL,
                    cache_result TEXT NOT NULL, category TEXT NOT NULL, bytes_cache INTEGER NOT NULL,
                    bytes_upstream INTEGER NOT NULL, duration_ms INTEGER NOT NULL, content_type TEXT);
                """;
            command.ExecuteNonQuery();
        }

        var db = new Database(path);
        _ = new Database(path); // a second start must not try to add them again

        using var check = db.Open();
        using var info = check.CreateCommand();
        info.CommandText = "SELECT COUNT(*) FROM pragma_table_info('requests') WHERE name LIKE 'tls_%'";
        Assert.Equal(7L, (long)info.ExecuteScalar()!);
    }

    private static byte[] Frame(byte[] payload) =>
        [22, 3, 1, (byte)(payload.Length >> 8), (byte)payload.Length, .. payload];

    /// <summary>
    /// Runs a real TLS handshake between SslStream client and server through a relay that feeds an observer per
    /// direction, the same way the tunnel does.
    /// </summary>
    private async Task<(CapturingObserver Client, TlsHandshakeObserver Server)> RelayHandshakeAsync(
        SslProtocols protocols, bool captureClient = false)
    {
        using var serverListener = StartServer(protocols);
        using var relayListener = new TcpListener(IPAddress.Loopback, 0);
        relayListener.Start();

        var clientObserver = new CapturingObserver(captureClient);
        var serverObserver = new TlsHandshakeObserver(fromServer: true);

        var relay = Task.Run(async () =>
        {
            using var downstream = await relayListener.AcceptTcpClientAsync();
            using var upstream = new TcpClient();
            await upstream.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)serverListener.LocalEndpoint).Port);
            var a = Pump(downstream.GetStream(), upstream.GetStream(), clientObserver.Feed);
            var b = Pump(upstream.GetStream(), downstream.GetStream(), data => serverObserver.Feed(data));
            await Task.WhenAny(a, b);
        });

        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)relayListener.LocalEndpoint).Port);
            await using var ssl = new SslStream(client.GetStream());
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "test.example",
                EnabledSslProtocols = protocols,
                ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            });
        }

        await relay.WaitAsync(TimeSpan.FromSeconds(10));
        return (clientObserver, serverObserver);
    }

    private static async Task Pump(Stream from, Stream to, Action<byte[]> observe)
    {
        var buffer = new byte[16 * 1024];
        try
        {
            int read;
            while ((read = await from.ReadAsync(buffer)) > 0)
            {
                observe(buffer[..read]);
                await to.WriteAsync(buffer.AsMemory(0, read));
            }
        }
        catch (IOException)
        {
        }
    }

    private TcpListener StartServer(SslProtocols protocols)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient socket;
                try
                {
                    socket = await listener.AcceptTcpClientAsync();
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    using (socket)
                    {
                        await using var ssl = new SslStream(socket.GetStream());
                        try
                        {
                            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                            {
                                ServerCertificate = _serverCert,
                                EnabledSslProtocols = protocols,
                                ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],
                            });
                            _ = await ssl.ReadAsync(new byte[1]);
                        }
                        catch (Exception ex) when (ex is IOException or AuthenticationException)
                        {
                        }
                    }
                });
            }
        });
        return listener;
    }

    private static X509Certificate2 CreateServerCertificate(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(name);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));

        // Round-trip through PKCS#12 so the private key is usable by SslStream on every platform.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>A client-side observer that can also keep the raw bytes it saw.</summary>
    private sealed class CapturingObserver(bool capture)
    {
        private readonly TlsHandshakeObserver _observer = new(fromServer: false);
        private readonly MemoryStream _bytes = new();

        public bool? IsTls => _observer.IsTls;

        public ClientHelloInfo? ClientHello => _observer.ClientHello;

        public byte[]? CapturedBytes => capture ? _bytes.ToArray() : null;

        public void Feed(byte[] data)
        {
            if (capture && _bytes.Length < 64 * 1024)
            {
                _bytes.Write(data);
            }

            _observer.Feed(data);
        }
    }
}
