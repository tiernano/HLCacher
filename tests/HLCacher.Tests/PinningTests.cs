using System.Net.Sockets;
using System.Security.Authentication;
using HLCacher.Configuration;
using HLCacher.Devices;
using HLCacher.Pac;
using HLCacher.Storage;
using HLCacher.Tls;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace HLCacher.Tests;

public sealed class PinningTests : IDisposable
{
    private static readonly ResolvedDevice Phone = new("user:phone", "172.17.0.1", TlsMode.All, "device");
    private static readonly ResolvedDevice Laptop = new("user:laptop", "172.17.0.1", TlsMode.All, "device");

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "hlcacher-pin-" + Guid.NewGuid().ToString("N"));
    private readonly MutableTime _time = new(new DateTimeOffset(2026, 10, 23, 12, 0, 0, TimeSpan.Zero));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public void Handshake_failures_are_classified_from_the_exception()
    {
        // What SslStream throws on Linux when curl, browsers or openssl refuse the certificate.
        var alert = new AuthenticationException("Authentication failed, see inner exception.",
            new Exception("SSL Handshake failed with OpenSSL error - SSL_ERROR_SSL.",
                new Exception("error:0A000418:SSL routines::tlsv1 alert unknown ca")));
        Assert.Equal(HandshakeOutcome.Rejected, PinningDetector.Classify(alert));

        var reset = new IOException("Unable to read data from the transport connection: Connection reset by peer.",
            new SocketException((int)SocketError.ConnectionReset));
        Assert.Equal(HandshakeOutcome.Dropped, PinningDetector.Classify(reset));
        Assert.Equal(HandshakeOutcome.Dropped, PinningDetector.Classify(new IOException("Received an unexpected EOF or 0 bytes from the transport stream.")));
        Assert.Equal(HandshakeOutcome.Failed, PinningDetector.Classify(new IOException("The handshake failed due to an unexpected packet format.")));

        // HLCacher's own problems are never learned.
        var cipher = new AuthenticationException("Authentication failed, see inner exception.",
            new Exception("error:0A0000C1:SSL routines::no shared cipher"));
        Assert.Equal(HandshakeOutcome.Failed, PinningDetector.Classify(cipher));
    }

    [Fact]
    public async Task Two_rejected_handshakes_make_a_host_passthrough_for_every_device()
    {
        var (store, detector) = Create();
        await store.SetCaStateAsync(Phone.Id, CaStates.Trusted);

        await detector.ReportAsync(Phone, "api.bank.example", HandshakeOutcome.Rejected);
        Assert.False(store.IsPassthrough("api.bank.example"));
        Assert.Single(detector.Suspects());

        await detector.ReportAsync(Phone, "api.bank.example", HandshakeOutcome.Dropped);
        Assert.True(store.IsPassthrough("api.bank.example"));
        Assert.Empty(detector.Suspects());

        var entry = Assert.Single(await store.ListPassthroughAsync(), e => e.Source == PassthroughSources.Learned);
        Assert.Equal("api.bank.example", entry.Pattern);
        Assert.Equal(["user:phone"], entry.Devices);
        Assert.Contains("certificate rejected x1", entry.Reason);
        Assert.Null(entry.ExpiresAt);

        var interceptor = new TlsInterceptor(store, Options(new TlsOptions { Enabled = true }));
        var hello = new ClientHelloInfo("api.bank.example", ["http/1.1"], [], 0, false);
        Assert.Equal("passthrough list", interceptor.ReasonToTunnel("api.bank.example", hello, Laptop));
    }

    [Fact]
    public async Task Failures_outside_the_window_or_followed_by_success_are_forgotten()
    {
        var (store, detector) = Create();

        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Rejected);
        _time.Advance(TimeSpan.FromMinutes(11));
        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Rejected);
        Assert.False(store.IsPassthrough("a.example"));

        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Success);
        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Rejected);
        Assert.False(store.IsPassthrough("a.example"));
        Assert.Equal(CaStates.Trusted, store.CaStateOf(Phone.Id));
    }

    [Fact]
    public async Task Silent_closes_need_three()
    {
        var (store, detector) = Create();

        await detector.ReportAsync(Phone, "chat.example", HandshakeOutcome.SilentClose);
        await detector.ReportAsync(Phone, "chat.example", HandshakeOutcome.SilentClose);
        Assert.False(store.IsPassthrough("chat.example"));
        await detector.ReportAsync(Phone, "chat.example", HandshakeOutcome.SilentClose);
        Assert.True(store.IsPassthrough("chat.example"));

        // A mix of signals counts towards the silent-close threshold.
        await detector.ReportAsync(Phone, "mixed.example", HandshakeOutcome.SilentClose);
        await detector.ReportAsync(Phone, "mixed.example", HandshakeOutcome.Dropped);
        Assert.False(store.IsPassthrough("mixed.example"));
        await detector.ReportAsync(Phone, "mixed.example", HandshakeOutcome.SilentClose);
        Assert.Contains("closed without a request x2, handshake dropped x1",
            Assert.Single(await store.ListPassthroughAsync(), e => e.Pattern == "mixed.example").Reason);

        // Other failures are logged but teach nothing.
        await detector.ReportAsync(Phone, "b.example", HandshakeOutcome.Failed);
        await detector.ReportAsync(Phone, "b.example", HandshakeOutcome.Failed);
        Assert.False(store.IsPassthrough("b.example"));
    }

    [Fact]
    public async Task A_device_failing_everywhere_is_marked_untrusted_and_its_lessons_rolled_back()
    {
        var (store, detector) = Create();

        // Twice on one host: learned, before the pattern is clear.
        await detector.ReportAsync(Phone, "h0.example", HandshakeOutcome.Rejected);
        await detector.ReportAsync(Phone, "h0.example", HandshakeOutcome.Rejected);
        Assert.True(store.IsPassthrough("h0.example"));

        for (var i = 1; i <= 5; i++)
        {
            await detector.ReportAsync(Phone, $"h{i}.example", HandshakeOutcome.Rejected);
        }

        Assert.Equal(CaStates.Untrusted, store.CaStateOf(Phone.Id));
        Assert.False(store.IsPassthrough("h0.example"));
        Assert.DoesNotContain(await store.ListPassthroughAsync(), e => e.Source == PassthroughSources.Learned);

        var interceptor = new TlsInterceptor(store, Options(new TlsOptions { Enabled = true }));
        var hello = new ClientHelloInfo("h9.example", ["http/1.1"], [], 0, false);
        Assert.Equal("device doesn't trust the HLCacher CA", interceptor.ReasonToTunnel("h9.example", hello, Phone));
        Assert.Null(interceptor.ReasonToTunnel("h9.example", hello, Laptop));

        // Retry (after installing the CA) clears the mark.
        await store.SetCaStateAsync(Phone.Id, CaStates.Unknown);
        Assert.Null(interceptor.ReasonToTunnel("h9.example", hello, Phone));
    }

    [Fact]
    public async Task An_untrusted_mark_lapses_so_the_device_is_tried_again()
    {
        var (store, _) = Create();
        await store.SetCaStateAsync(Phone.Id, CaStates.Untrusted);

        _time.Advance(TimeSpan.FromMinutes(59));
        Assert.Equal(CaStates.Untrusted, store.CaStateOf(Phone.Id));
        _time.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(CaStates.Unknown, store.CaStateOf(Phone.Id));
        Assert.Equal(CaStates.Unknown, (await store.ListDevicesAsync()).Single(d => d.Id == Phone.Id).CaState);

        var (never, _) = Create(new TlsOptions { Detection = { UntrustedRetryMinutes = 0 } });
        Assert.Equal(CaStates.Untrusted, never.CaStateOf(Phone.Id));
    }

    [Fact]
    public async Task A_device_that_has_succeeded_is_never_marked_untrusted()
    {
        var (store, detector) = Create();
        await detector.ReportAsync(Laptop, "ok.example", HandshakeOutcome.Success);

        for (var i = 0; i < 8; i++)
        {
            await detector.ReportAsync(Laptop, $"p{i}.example", HandshakeOutcome.Rejected);
        }

        Assert.Equal(CaStates.Trusted, store.CaStateOf(Laptop.Id));
        Assert.Equal(8, detector.Suspects().Count);
    }

    [Fact]
    public async Task Learning_can_be_turned_off()
    {
        var (store, detector) = Create(new TlsOptions { AutoPassthrough = false });
        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Rejected);
        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Rejected);
        Assert.False(store.IsPassthrough("a.example"));
    }

    [Fact]
    public async Task Learned_entries_expire_when_configured_and_keep_makes_them_manual()
    {
        var (store, detector) = Create(new TlsOptions { LearnedExpiryDays = 30 });
        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Rejected);
        await detector.ReportAsync(Phone, "a.example", HandshakeOutcome.Rejected);
        await detector.ReportAsync(Phone, "b.example", HandshakeOutcome.Rejected);
        await detector.ReportAsync(Phone, "b.example", HandshakeOutcome.Rejected);

        var b = Assert.Single(await store.ListPassthroughAsync(), e => e.Pattern == "b.example");
        Assert.True(await store.UpdatePassthroughAsync(b.Id, enabled: null, keep: true));

        _time.Advance(TimeSpan.FromDays(31));
        Assert.False(store.IsPassthrough("a.example")); // no reload needed: expiry applies on its own
        Assert.True(store.IsPassthrough("b.example"));
        Assert.Equal(PassthroughSources.Manual, Assert.Single(await store.ListPassthroughAsync(), e => e.Pattern == "b.example").Source);
    }

    [Fact]
    public async Task Seed_list_is_added_once_and_removed_seeds_stay_off()
    {
        var store = CreateStore(new TlsOptions());
        Assert.True(store.IsPassthrough("gateway.icloud.com"));
        Assert.True(store.IsPassthrough("web.whatsapp.com"));
        Assert.False(store.IsPassthrough("storage.googleapis.com"));

        var seed = Assert.Single(await store.ListPassthroughAsync(), e => e.Pattern == "*.icloud.com");
        Assert.Equal(("seed", "Apple"), (seed.Source, seed.Category));
        Assert.True(await store.DeletePassthroughAsync(seed.Id));
        Assert.False(store.IsPassthrough("gateway.icloud.com"));

        // A restart seeds again but leaves the disabled entry alone.
        SqliteConnection.ClearAllPools();
        var again = CreateStore(new TlsOptions());
        Assert.False(again.IsPassthrough("gateway.icloud.com"));
        Assert.False(Assert.Single(await again.ListPassthroughAsync(), e => e.Pattern == "*.icloud.com").Enabled);

        // Categories can be switched off in config.
        var onlyApple = CreateStore(new TlsOptions { SeedCategories = ["Apple"] });
        Assert.True(onlyApple.IsPassthrough("www.apple.com"));
        Assert.False(onlyApple.IsPassthrough("web.whatsapp.com"));
        Assert.False(Assert.Single(await onlyApple.ListPassthroughAsync(), e => e.Pattern == "*.whatsapp.com").Active);
    }

    [Fact]
    public async Task Every_device_that_learns_a_host_is_listed_once()
    {
        var (store, _) = Create();
        await store.LearnPassthroughAsync("app.example", "rejected", Phone.Id);
        await store.LearnPassthroughAsync("app.example", "rejected", Laptop.Id);
        await store.LearnPassthroughAsync("app.example", "rejected", Phone.Id);

        var entry = Assert.Single(await store.ListPassthroughAsync(), e => e.Pattern == "app.example");
        Assert.Equal(["user:phone", "user:laptop"], entry.Devices);
    }

    [Fact]
    public async Task Rolling_back_an_untrusted_device_turns_off_what_it_reenabled()
    {
        var (store, detector) = Create();
        BypassRule.TryParse("app.example", out var rule, out _);
        var manual = await store.AddPassthroughAsync(rule, "added by hand");
        await store.UpdatePassthroughAsync(manual!.Id, enabled: false, keep: false);
        await store.LearnPassthroughAsync("shared.example", "rejected", Laptop.Id);

        // The phone has no CA, but at first that looks like pinning: it turns app.example back on.
        await detector.ReportAsync(Phone, "app.example", HandshakeOutcome.Rejected);
        await detector.ReportAsync(Phone, "app.example", HandshakeOutcome.Rejected);
        await store.LearnPassthroughAsync("shared.example", "rejected", Phone.Id);
        Assert.True(store.IsPassthrough("app.example"));

        for (var i = 1; i <= 5; i++)
        {
            await detector.ReportAsync(Phone, $"h{i}.example", HandshakeOutcome.Rejected);
        }

        Assert.Equal(CaStates.Untrusted, store.CaStateOf(Phone.Id));
        Assert.False(store.IsPassthrough("app.example"));
        var entries = await store.ListPassthroughAsync();
        var app = Assert.Single(entries, e => e.Pattern == "app.example");
        Assert.False(app.Enabled);
        Assert.Equal("added by hand", app.Reason);
        Assert.Empty(app.Devices);
        Assert.Equal(["user:laptop"], Assert.Single(entries, e => e.Pattern == "shared.example").Devices);
        Assert.True(store.IsPassthrough("shared.example"));
    }

    [Fact]
    public async Task Learning_a_host_reenables_a_disabled_entry_and_adds_the_device()
    {
        var (store, detector) = Create();
        BypassRule.TryParse("app.example", out var rule, out _);
        var manual = await store.AddPassthroughAsync(rule, "added by hand");
        await store.UpdatePassthroughAsync(manual!.Id, enabled: false, keep: false);
        Assert.False(store.IsPassthrough("app.example"));

        await detector.ReportAsync(Phone, "app.example", HandshakeOutcome.Rejected);
        await detector.ReportAsync(Phone, "app.example", HandshakeOutcome.Rejected);

        var entry = Assert.Single(await store.ListPassthroughAsync(), e => e.Pattern == "app.example");
        Assert.True(entry.Active);
        Assert.Equal(PassthroughSources.Manual, entry.Source);
        Assert.Equal("added by hand", entry.Reason);
        Assert.Equal(["user:phone"], entry.Devices);
    }

    private (DeviceStore Store, PinningDetector Detector) Create(TlsOptions? tls = null)
    {
        var options = Options(tls ?? new TlsOptions());
        var store = new DeviceStore(new Database(Path.Combine(_dir, "db.sqlite")), _time, options);
        return (store, new PinningDetector(store, _time, options, NullLogger<PinningDetector>.Instance));
    }

    private DeviceStore CreateStore(TlsOptions tls) =>
        new(new Database(Path.Combine(_dir, "db.sqlite")), _time, Options(tls));

    private IOptions<HLCacherOptions> Options(TlsOptions tls) =>
        Microsoft.Extensions.Options.Options.Create(new HLCacherOptions { DataPath = _dir, Tls = tls });

    private sealed class MutableTime(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}
