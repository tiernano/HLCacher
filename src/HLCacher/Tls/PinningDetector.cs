using HLCacher.Configuration;
using HLCacher.Devices;
using Microsoft.Extensions.Options;

namespace HLCacher.Tls;

/// <summary>How an intercepted client handshake ended, as far as pinning detection is concerned.</summary>
public enum HandshakeOutcome
{
    /// <summary>The client sent a certificate alert (unknown CA, bad certificate, ...).</summary>
    Rejected,

    /// <summary>The client closed or reset the connection during the handshake.</summary>
    Dropped,

    /// <summary>The handshake completed, then the client closed within seconds without a request.</summary>
    SilentClose,

    /// <summary>The client sent at least one request over the decrypted connection.</summary>
    Success,

    /// <summary>The handshake failed for some other reason (no shared cipher, protocol version, timeout).</summary>
    Failed,
}

/// <summary>A (device, host) pair with recent failures that hasn't (yet) crossed a threshold.</summary>
public sealed record HandshakeSuspect(string Device, string Host, int Rejected, int Dropped, int SilentCloses, DateTimeOffset LastSeen);

/// <summary>
/// Learns pinned hosts from failed intercepted handshakes (docs/TLS-INTERCEPTION.md, "Pinning detection").
/// Keeps a short in-memory window of outcomes per (device, host). When a pair crosses a threshold the host goes
/// on the passthrough list for every device. A device that fails on many hosts and has never succeeded is marked
/// as not trusting the CA instead, and what it taught is rolled back.
/// </summary>
public sealed class PinningDetector
{
    private const int MaxPairs = 10_000;

    private readonly DeviceStore _devices;
    private readonly TimeProvider _time;
    private readonly TlsOptions _options;
    private readonly ILogger<PinningDetector> _logger;
    private readonly Dictionary<(string Device, string Host), List<(DateTimeOffset At, HandshakeOutcome Outcome)>> _window = [];
    private readonly object _lock = new();

    public PinningDetector(DeviceStore devices, TimeProvider time, IOptions<HLCacherOptions> options, ILogger<PinningDetector> logger)
    {
        _devices = devices;
        _time = time;
        _options = options.Value.Tls;
        _logger = logger;
    }

    private PinningDetectionOptions Detection => _options.Detection;

    private TimeSpan Window => TimeSpan.FromMinutes(Math.Max(1, Detection.WindowMinutes));

    /// <summary>
    /// Classifies a failed server-side handshake from the exception it threw. Only certificate alerts and
    /// disconnects count as the client refusing HLCacher; anything else is HLCacher's or the network's problem.
    /// </summary>
    public static HandshakeOutcome Classify(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
        {
            var message = e.Message;
            if (message.Contains("alert unknown ca", StringComparison.OrdinalIgnoreCase) ||
                message.Contains("alert bad certificate", StringComparison.OrdinalIgnoreCase) ||
                message.Contains("alert certificate unknown", StringComparison.OrdinalIgnoreCase) ||
                message.Contains("alert unsupported certificate", StringComparison.OrdinalIgnoreCase))
            {
                return HandshakeOutcome.Rejected;
            }

            // "Received an unexpected EOF or 0 bytes", or a reset (SocketException inside an IOException).
            if (e is System.Net.Sockets.SocketException or EndOfStreamException ||
                message.Contains("unexpected eof", StringComparison.OrdinalIgnoreCase) ||
                message.Contains("connection reset", StringComparison.OrdinalIgnoreCase))
            {
                return HandshakeOutcome.Dropped;
            }
        }

        return HandshakeOutcome.Failed;
    }

    /// <summary>Records an outcome and applies the learning rule. Never throws.</summary>
    public async Task ReportAsync(ResolvedDevice device, string host, HandshakeOutcome outcome)
    {
        try
        {
            await ApplyAsync(device.Id, host.ToLowerInvariant(), outcome);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Pinning detection failed for {Device} / {Host}", device.Id, host);
        }
    }

    /// <summary>Pairs with failures inside the window, below the learning threshold.</summary>
    public IReadOnlyList<HandshakeSuspect> Suspects()
    {
        var now = _time.GetUtcNow();
        lock (_lock)
        {
            Prune(now);
            return _window
                .Select(p => new HandshakeSuspect(
                    p.Key.Device,
                    p.Key.Host,
                    p.Value.Count(e => e.Outcome == HandshakeOutcome.Rejected),
                    p.Value.Count(e => e.Outcome == HandshakeOutcome.Dropped),
                    p.Value.Count(e => e.Outcome == HandshakeOutcome.SilentClose),
                    p.Value.Max(e => e.At)))
                .OrderByDescending(s => s.LastSeen)
                .ToList();
        }
    }

    private async Task ApplyAsync(string deviceId, string host, HandshakeOutcome outcome)
    {
        var now = _time.GetUtcNow();
        if (outcome == HandshakeOutcome.Success)
        {
            lock (_lock)
            {
                _window.Remove((deviceId, host));
            }

            if (_devices.CaStateOf(deviceId) != CaStates.Trusted)
            {
                await _devices.SetCaStateAsync(deviceId, CaStates.Trusted);
            }

            return;
        }

        if (outcome == HandshakeOutcome.Failed || !_options.AutoPassthrough)
        {
            return;
        }

        string? learn = null;
        var untrusted = false;
        lock (_lock)
        {
            Prune(now);
            if (!_window.TryGetValue((deviceId, host), out var events))
            {
                if (_window.Count >= MaxPairs)
                {
                    return;
                }

                _window[(deviceId, host)] = events = [];
            }

            events.Add((now, outcome));

            // A device that has never completed a request through HLCacher and fails everywhere hasn't installed
            // the CA (or ignores user CAs, like most Android apps): its failures say nothing about the hosts.
            var failingHosts = _window.Keys.Count(k => k.Device == deviceId);
            if (_devices.CaStateOf(deviceId) != CaStates.Trusted && failingHosts >= Detection.UntrustedDeviceHosts)
            {
                untrusted = true;
                foreach (var key in _window.Keys.Where(k => k.Device == deviceId).ToList())
                {
                    _window.Remove(key);
                }
            }
            else
            {
                var rejected = events.Count(e => e.Outcome is HandshakeOutcome.Rejected or HandshakeOutcome.Dropped);
                // Silent closes are the weaker signal (browsers drop unused preconnects), so they need more of them;
                // a mix of both counts towards the silent-close threshold.
                if (rejected >= Detection.RejectThreshold || events.Count >= Detection.SilentCloseThreshold)
                {
                    learn = Describe(events);
                }

                if (learn is not null)
                {
                    _window.Remove((deviceId, host));
                }
            }
        }

        if (untrusted)
        {
            await _devices.SetCaStateAsync(deviceId, CaStates.Untrusted);
            var removed = await _devices.RollBackLearnedAsync(deviceId, now - Window);
            _logger.LogWarning(
                "Device {Device} failed TLS on {Count}+ hosts and never succeeded: marked as not trusting the HLCacher CA, " +
                "its HTTPS is tunnelled from now on ({Removed} learned entries rolled back)",
                deviceId, Detection.UntrustedDeviceHosts, removed);
        }
        else if (learn is not null)
        {
            await _devices.LearnPassthroughAsync(host, learn, deviceId);
            _logger.LogInformation("Learned TLS passthrough for {Host} from {Device}: {Reason}", host, deviceId, learn);
        }
    }

    private static string Describe(IEnumerable<(DateTimeOffset At, HandshakeOutcome Outcome)> events) =>
        string.Join(", ", events.GroupBy(e => e.Outcome).Select(g => g.Key switch
        {
            HandshakeOutcome.Rejected => $"certificate rejected x{g.Count()}",
            HandshakeOutcome.Dropped => $"handshake dropped x{g.Count()}",
            HandshakeOutcome.SilentClose => $"closed without a request x{g.Count()}",
            _ => $"{g.Key} x{g.Count()}",
        }));

    private void Prune(DateTimeOffset now)
    {
        var cutoff = now - Window;
        foreach (var (key, events) in _window.ToList())
        {
            events.RemoveAll(e => e.At < cutoff);
            if (events.Count == 0)
            {
                _window.Remove(key);
            }
        }
    }
}
