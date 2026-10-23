using System.IO.Pipelines;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HLCacher.Configuration;
using HLCacher.Devices;
using HLCacher.Pac;
using HLCacher.Storage;
using HLCacher.Tls;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace HLCacher.Tests;

public sealed class InterceptionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "hlcacher-int-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Theory]
    [InlineData("Basic " + "YnVpbGRib3g6", "buildbox")] // "buildbox:"
    [InlineData("Basic " + "QnVpbGRCb3g6c2VjcmV0", "buildbox")] // "BuildBox:secret"
    [InlineData("Basic " + "YnVpbGRib3g=", "buildbox")] // "buildbox", no colon
    [InlineData("Basic " + "OnBhc3N3b3Jk", null)] // ":password"
    [InlineData("Bearer abc", null)]
    [InlineData("Basic !!!", null)]
    [InlineData(null, null)]
    public void Proxy_username_names_the_device(string? header, string? expected) =>
        Assert.Equal(expected, ProxyUser.FromHeader(header));

    [Fact]
    public void Proxy_username_is_read_from_a_connect_header() =>
        Assert.Equal("nas", ProxyUser.FromConnectHeader(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nproxy-authorization: Basic bmFzOg==\r\n\r\n"));

    [Theory]
    [InlineData("example.com", "example.com", true)]
    [InlineData("example.com", "www.example.com", false)]
    [InlineData("*.example.com", "example.com", true)]
    [InlineData("*.example.com", "a.b.example.com", true)]
    [InlineData("*.example.com", "badexample.com", false)]
    [InlineData("*cdn*", "img.cdn.net", true)]
    [InlineData("10.1.2.3", "10.1.2.3", true)]
    [InlineData("10.1.2.3", "10.1.2.4", false)]
    [InlineData("<local>", "nas", true)]
    [InlineData("<local>", "nas.lan", false)]
    public void Host_patterns_match_like_the_pac_file(string pattern, string host, bool expected) =>
        Assert.Equal(expected, HostMatcher.FromPatterns([pattern]).Matches(host));

    [Fact]
    public async Task Device_mode_comes_from_device_then_port_then_rule_then_default()
    {
        var store = CreateStore(new TlsOptions { ProfilePorts = { [3129] = TlsMode.All } });

        Assert.Equal(new ResolvedDevice("ip:10.0.5.7", "10.0.5.7", TlsMode.Off, "default"), store.Resolve(null, 3128, "10.0.5.7"));

        await store.AddRuleAsync("10.0.5.0/24", "lab", TlsMode.Allowlist);
        Assert.Equal(TlsMode.Allowlist, store.Resolve(null, 3128, "10.0.5.7").Mode);
        Assert.Equal("rule", store.Resolve(null, 3128, "10.0.5.7").ModeSource);

        // A profile port names the device and fixes its mode, over IP rules.
        var viaPort = store.Resolve(null, 3129, "10.0.5.7");
        Assert.Equal(("port:3129", TlsMode.All, "port"), (viaPort.Id, viaPort.Mode, viaPort.ModeSource));

        // A username names the device; its own setting wins over everything.
        Assert.Equal("user:buildbox", store.Resolve("buildbox", 3129, "10.0.5.7").Id);
        Assert.Equal(TlsMode.All, store.Resolve("buildbox", 3129, "10.0.5.7").Mode);
        await store.SetDeviceAsync("user:buildbox", "Build box", TlsMode.Off);
        Assert.Equal(TlsMode.Off, store.Resolve("buildbox", 3129, "10.0.5.7").Mode);

        await store.SetDefaultModeAsync(TlsMode.Allowlist);
        Assert.Equal(TlsMode.Allowlist, store.Resolve(null, 3128, "192.168.1.9").Mode);
    }

    [Fact]
    public async Task Devices_are_listed_with_their_effective_mode()
    {
        var store = CreateStore(new TlsOptions());
        store.Touch(store.Resolve("laptop", 3128, "172.17.0.1"));
        await store.SetDefaultModeAsync(TlsMode.All);

        var device = Assert.Single(await store.ListDevicesAsync());
        Assert.Equal("user:laptop", device.Id);
        Assert.Null(device.Mode);
        Assert.Equal(TlsMode.All, device.EffectiveMode);
        Assert.Equal("172.17.0.1", device.LastIp);

        // An IP rule applies to a named device's connections, so the list shows it too.
        await store.SetDefaultModeAsync(TlsMode.Off);
        await store.AddRuleAsync("172.17.0.0/16", null, TlsMode.Allowlist);
        device = Assert.Single(await store.ListDevicesAsync());
        Assert.Equal(TlsMode.Allowlist, device.EffectiveMode);
        Assert.Equal(store.Resolve("laptop", 3128, "172.17.0.1").ModeSource, device.ModeSource);
    }

    [Fact]
    public async Task Interception_decision_follows_mode_lists_and_client_hello()
    {
        var store = CreateStore(new TlsOptions());
        var interceptor = new TlsInterceptor(store, Options(new TlsOptions { Enabled = true }));
        var all = new ResolvedDevice("user:a", null, TlsMode.All, "device");
        var allowlist = all with { Mode = TlsMode.Allowlist };
        var hello = new ClientHelloInfo("pkg.example", ["h2", "http/1.1"], ["TLS 1.3"], 10, false);

        Assert.Null(interceptor.ReasonToTunnel("pkg.example", hello, all));
        Assert.Equal("mode off", interceptor.ReasonToTunnel("pkg.example", hello, all with { Mode = TlsMode.Off }));
        Assert.Equal("not TLS", interceptor.ReasonToTunnel("pkg.example", null, all));
        Assert.NotNull(interceptor.ReasonToTunnel("pkg.example", hello with { EncryptedClientHello = true }, all));
        Assert.NotNull(interceptor.ReasonToTunnel("pkg.example", hello with { Alpn = ["h2"] }, all));
        Assert.NotNull(interceptor.ReasonToTunnel("other.example", hello, all));
        Assert.Null(interceptor.ReasonToTunnel("pkg.example", hello with { ServerName = null }, all));

        Assert.Equal("not on the interception allowlist", interceptor.ReasonToTunnel("pkg.example", hello, allowlist));
        BypassRule.TryParse("*.example", out var rule, out _);
        await store.AddAllowlistAsync(rule, null);
        Assert.Null(interceptor.ReasonToTunnel("pkg.example", hello, allowlist));

        BypassRule.TryParse("pkg.example", out var pinned, out _);
        await store.AddPassthroughAsync(pinned, "pinned");
        Assert.Equal("passthrough list", interceptor.ReasonToTunnel("pkg.example", hello, all));

        var disabled = new TlsInterceptor(store, Options(new TlsOptions { Enabled = false }));
        Assert.False(disabled.MayIntercept(all));
    }

    [Fact]
    public void Http2_is_offered_only_when_the_client_asks_and_the_pipeline_exists()
    {
        var store = CreateStore(new TlsOptions());
        var pipeline = new Http2Pipeline { Next = _ => Task.CompletedTask };
        var both = new ClientHelloInfo("pkg.example", ["h2", "http/1.1"], [], 0, false);
        var h1 = both with { Alpn = ["http/1.1"] };
        System.Net.Security.SslApplicationProtocol[] h2First =
            [System.Net.Security.SslApplicationProtocol.Http2, System.Net.Security.SslApplicationProtocol.Http11];
        System.Net.Security.SslApplicationProtocol[] h1Only = [System.Net.Security.SslApplicationProtocol.Http11];

        var interceptor = new TlsInterceptor(store, Options(new TlsOptions { Enabled = true }), pipeline);
        Assert.Equal(h2First, interceptor.ClientProtocols(both));
        Assert.Equal(h1Only, interceptor.ClientProtocols(h1));
        Assert.Equal(h1Only, interceptor.ClientProtocols(both with { Alpn = [] }));

        // Turned off, or no HTTP/2 endpoint to hand the connection to.
        Assert.Equal(h1Only, new TlsInterceptor(store, Options(new TlsOptions { Enabled = true, Http2 = false }), pipeline).ClientProtocols(both));
        Assert.Equal(h1Only, new TlsInterceptor(store, Options(new TlsOptions { Enabled = true })).ClientProtocols(both));

        // h2-only clients (gRPC) stay tunnelled.
        var all = new ResolvedDevice("user:a", null, TlsMode.All, "device");
        Assert.Equal("client offers only HTTP/2 (gRPC)", interceptor.ReasonToTunnel("pkg.example", both with { Alpn = ["h2"] }, all));
    }

    [Fact]
    public async Task ClientHello_is_peeked_without_consuming_it()
    {
        var pipe = new Pipe();
        var hello = await CaptureClientHelloAsync();

        // Arrives in two writes.
        await pipe.Writer.WriteAsync(hello.AsMemory(0, 20));
        var peek = TlsInterceptor.PeekClientHelloAsync(pipe.Reader, CancellationToken.None);
        await pipe.Writer.WriteAsync(hello.AsMemory(20));
        var observer = await peek;

        Assert.Equal("peek.example", observer.ClientHello!.ServerName);
        var result = await pipe.Reader.ReadAsync();
        Assert.Equal(hello.Length, result.Buffer.Length); // every byte still there for the tunnel or SslStream
        pipe.Reader.AdvanceTo(result.Buffer.End);
    }

    [Fact]
    public async Task Peek_gives_up_on_non_tls()
    {
        var pipe = new Pipe();
        await pipe.Writer.WriteAsync(Encoding.ASCII.GetBytes("SSH-2.0-OpenSSH_9.6\r\n"));
        var observer = await TlsInterceptor.PeekClientHelloAsync(pipe.Reader, CancellationToken.None);

        Assert.False(observer.IsTls);
        Assert.Null(observer.ClientHello);
    }

    [Fact]
    public async Task Peek_timeout_leaves_a_partial_hello_readable_straight_away()
    {
        var pipe = new Pipe();
        var hello = await CaptureClientHelloAsync();
        await pipe.Writer.WriteAsync(hello.AsMemory(0, 20)); // and the rest never comes

        var observer = await TlsInterceptor.PeekClientHelloAsync(pipe.Reader, CancellationToken.None);

        Assert.Null(observer.ClientHello);
        var result = await pipe.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1));
        Assert.Equal(20, result.Buffer.Length);
        pipe.Reader.AdvanceTo(result.Buffer.End);
    }

    [Fact]
    public void Apple_profile_holds_the_ca_and_is_stable_for_the_same_ca()
    {
        using var ca = new CertificateAuthority(Options(new TlsOptions { Enabled = true }), TimeProvider.System, NullLogger<CertificateAuthority>.Instance);

        var profile = AppleProfile.Build(ca.Certificate);
        var plist = System.Xml.Linq.XDocument.Parse(profile, System.Xml.Linq.LoadOptions.None);
        var data = plist.Descendants("data").Single().Value;

        Assert.Equal(ca.Certificate.RawData, Convert.FromBase64String(data));
        Assert.Contains("<string>com.apple.security.root</string>", profile);
        Assert.Contains("<string>Configuration</string>", profile);
        Assert.Equal(profile, AppleProfile.Build(ca.Certificate));
    }

    [Fact]
    public async Task Ca_is_created_once_with_a_private_key_file_and_signs_leaves()
    {
        var options = Options(new TlsOptions { Enabled = true });
        using var ca = new CertificateAuthority(options, TimeProvider.System, NullLogger<CertificateAuthority>.Instance);
        var root = ca.Certificate;

        Assert.True(File.Exists(Path.Combine(_dir, "ca", "ca.key")));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(_dir, "ca", "ca.key")));
        }

        Assert.DoesNotContain("PRIVATE", ca.CertificatePem);

        // A second start loads the same CA instead of making a new one.
        using var again = new CertificateAuthority(options, TimeProvider.System, NullLogger<CertificateAuthority>.Instance);
        Assert.Equal(root.Thumbprint, again.Certificate.Thumbprint);

        var leaf = ca.GetLeaf("mirror.example").TargetCertificate;
        Assert.True(leaf.HasPrivateKey);
        Assert.True(leaf.MatchesHostname("mirror.example"));
        Assert.False(leaf.MatchesHostname("other.example"));
        Assert.True(leaf.NotAfter - DateTime.Now < TimeSpan.FromDays(31));

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        Assert.True(chain.Build(leaf), string.Join(", ", chain.ChainStatus.Select(s => s.StatusInformation)));

        Assert.Same(ca.GetLeaf("mirror.example"), ca.GetLeaf("mirror.example"));

        // A browser's parallel first connections share one leaf instead of minting one each.
        var parallel = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => ca.GetLeaf("parallel.example"))));
        Assert.All(parallel, leaf => Assert.Same(parallel[0], leaf));
        Assert.True(ca.GetLeaf("10.0.0.5").TargetCertificate.MatchesHostname("10.0.0.5"));
    }

    [Theory]
    [InlineData("hlcacher:3128", "all", "hlcacher:3129")]
    [InlineData("hlcacher:3128", "OFF", "hlcacher:3130")]
    [InlineData("hlcacher:3128", "allowlist", "hlcacher:3128")] // no such profile port
    [InlineData("hlcacher:3128", null, "hlcacher:3128")]
    public void Pac_mode_parameter_picks_the_profile_port(string address, string? mode, string expected)
    {
        var options = new HLCacherOptions { Tls = new TlsOptions { ProfilePorts = { [3129] = TlsMode.All, [3130] = TlsMode.Off } } };
        Assert.Equal(expected, PacEndpoints.ProfileAddress(address, mode, options));
    }

    private DeviceStore CreateStore(TlsOptions tls) =>
        new(new Database(Path.Combine(_dir, "db.sqlite")), TimeProvider.System, Options(tls));

    private IOptions<HLCacherOptions> Options(TlsOptions tls) =>
        Microsoft.Extensions.Options.Options.Create(new HLCacherOptions { DataPath = _dir, Tls = tls });

    private static async Task<byte[]> CaptureClientHelloAsync()
    {
        // Let SslStream write a real ClientHello into a pipe; the handshake never completes.
        var pipe = new Pipe();
        var stream = new DuplexStream(pipe.Writer.AsStream());
        var ssl = new System.Net.Security.SslStream(stream);
        _ = ssl.AuthenticateAsClientAsync("peek.example");
        var result = await pipe.Reader.ReadAsync();
        return System.Buffers.BuffersExtensions.ToArray(result.Buffer);
    }

    /// <summary>Writes go to the given stream; reads never complete.</summary>
    private sealed class DuplexStream(Stream writes) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
            Task.Delay(Timeout.Infinite, ct).ContinueWith(_ => 0, TaskScheduler.Default);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) =>
            new(ReadAsync([], 0, 0, ct));

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) =>
            writes.WriteAsync(buffer, ct);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
            writes.WriteAsync(buffer, offset, count, ct);

        public override void Flush() => writes.Flush();

        public override Task FlushAsync(CancellationToken ct) => writes.FlushAsync(ct);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => writes.Write(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
