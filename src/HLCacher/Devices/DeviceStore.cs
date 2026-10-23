using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using HLCacher.Configuration;
using HLCacher.Pac;
using HLCacher.Storage;
using Microsoft.Extensions.Options;

namespace HLCacher.Devices;

/// <summary>How HLCacher treats a device's HTTPS: tunnel it, decrypt only allowlisted hosts, or decrypt everything.</summary>
public enum TlsMode
{
    Off,
    Allowlist,
    All,
}

/// <summary>Who a connection came from, and the TLS mode that applies to it.</summary>
/// <param name="Id">"user:name", "port:3129" or "ip:10.0.0.5".</param>
/// <param name="ModeSource">What decided the mode: device, port, rule or default.</param>
public sealed record ResolvedDevice(string Id, string? Ip, TlsMode Mode, string ModeSource);

public sealed record DeviceRow(
    string Id,
    string? Name,
    TlsMode? Mode,
    TlsMode EffectiveMode,
    string ModeSource,
    string CaState,
    string? LastIp,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen);

public sealed record DeviceRule(long Id, string Network, string? Name, TlsMode Mode);

public sealed record HostListEntry(long Id, string Pattern, string? Note, string Source, DateTimeOffset CreatedAt);

/// <summary>
/// Devices seen through the proxy, their TLS modes, the IP rules, the default mode, and the two host lists
/// (interception allowlist, passthrough). Lookups on the connection path use an in-memory snapshot that is
/// rebuilt after every change.
/// </summary>
public sealed class DeviceStore
{
    public const string DefaultModeKey = "tls_default_mode";

    private static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);

    private readonly Database _db;
    private readonly TimeProvider _time;
    private readonly TlsOptions _options;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _touched = new();
    private volatile Snapshot _snapshot = Snapshot.Empty;

    public DeviceStore(Database db, TimeProvider time, IOptions<HLCacherOptions> options)
    {
        _db = db;
        _time = time;
        _options = options.Value.Tls;
        Reload();
    }

    public TlsMode DefaultMode => _snapshot.DefaultMode;

    public bool IsAllowlisted(string host) => _snapshot.Allowlist.Matches(host);

    public bool IsPassthrough(string host) => _snapshot.Passthrough.Matches(host);

    /// <summary>
    /// Identifies the device and its mode, in order: proxy username, profile port, client IP. For the mode, an
    /// explicit setting on the identified device wins, then the profile port, then the IP device's own setting,
    /// then an IP rule, then the default.
    /// </summary>
    public ResolvedDevice Resolve(string? proxyUser, int localPort, string? ip)
    {
        var snapshot = _snapshot;
        var portMode = _options.ProfilePorts.TryGetValue(localPort, out var p) ? p : (TlsMode?)null;
        var id = proxyUser is { Length: > 0 } ? $"user:{proxyUser}"
            : portMode is not null ? $"port:{localPort}"
            : ip is not null ? $"ip:{ip}"
            : "unknown";

        if (snapshot.Modes.TryGetValue(id, out var own) && own is { } ownMode)
        {
            return new ResolvedDevice(id, ip, ownMode, "device");
        }

        if (portMode is { } port)
        {
            return new ResolvedDevice(id, ip, port, "port");
        }

        if (ip is not null && snapshot.Modes.TryGetValue($"ip:{ip}", out var ipOwn) && ipOwn is { } ipMode)
        {
            return new ResolvedDevice(id, ip, ipMode, "device");
        }

        if (ip is not null && snapshot.RuleFor(ip) is { } rule)
        {
            return new ResolvedDevice(id, ip, rule.Mode, "rule");
        }

        return new ResolvedDevice(id, ip, snapshot.DefaultMode, "default");
    }

    /// <summary>Records that a device was seen; writes at most once a minute per device.</summary>
    public void Touch(ResolvedDevice device)
    {
        var now = _time.GetUtcNow();
        if (device.Id == "unknown" || (_touched.TryGetValue(device.Id, out var last) && now - last < TouchInterval))
        {
            return;
        }

        _touched[device.Id] = now;
        try
        {
            using var connection = _db.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO devices (id, last_ip, first_seen, last_seen) VALUES ($id, $ip, $now, $now)
                ON CONFLICT (id) DO UPDATE SET last_ip = COALESCE(excluded.last_ip, last_ip), last_seen = excluded.last_seen
                """;
            command.With("$id", device.Id).With("$ip", device.Ip).With("$now", Database.ToUnixMs(now));
            command.ExecuteNonQuery();
        }
        catch (Exception)
        {
            // Bookkeeping only; never fail a connection over it.
            _touched.TryRemove(device.Id, out _);
        }
    }

    public async Task<IReadOnlyList<DeviceRow>> ListDevicesAsync(CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, name, tls_mode, ca_state, last_ip, first_seen, last_seen FROM devices ORDER BY last_seen DESC
            """;
        await using var reader = await command.ExecuteReaderAsync(ct);
        var rows = new List<DeviceRow>();
        while (await reader.ReadAsync(ct))
        {
            var id = reader.GetString(0);
            var lastIp = reader.GetNullableString(4);
            var resolved = ResolveStored(id, lastIp);
            rows.Add(new DeviceRow(
                id,
                reader.GetNullableString(1),
                ParseMode(reader.GetNullableString(2)),
                resolved.Mode,
                resolved.ModeSource,
                reader.GetString(3),
                lastIp,
                Database.FromUnixMs(reader.GetInt64(5)),
                Database.FromUnixMs(reader.GetInt64(6))));
        }

        return rows;
    }

    /// <summary>Sets a device's name and mode (null mode = follow port, rules and default). Creates the device if needed.</summary>
    public async Task SetDeviceAsync(string id, string? name, TlsMode? mode, CancellationToken ct = default)
    {
        var now = Database.ToUnixMs(_time.GetUtcNow());
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                INSERT INTO devices (id, name, tls_mode, first_seen, last_seen) VALUES ($id, $name, $mode, $now, $now)
                ON CONFLICT (id) DO UPDATE SET name = excluded.name, tls_mode = excluded.tls_mode
                """;
            command.With("$id", id)
                .With("$name", string.IsNullOrWhiteSpace(name) ? null : name.Trim())
                .With("$mode", mode?.ToString())
                .With("$now", now);
            await command.ExecuteNonQueryAsync(ct);
        }

        Reload();
    }

    public async Task<bool> DeleteDeviceAsync(string id, CancellationToken ct = default)
    {
        bool deleted;
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = "DELETE FROM devices WHERE id = $id";
            command.With("$id", id);
            deleted = await command.ExecuteNonQueryAsync(ct) > 0;
        }

        _touched.TryRemove(id, out _);
        Reload();
        return deleted;
    }

    public IReadOnlyList<DeviceRule> ListRules() => _snapshot.Rules.Select(r => r.Rule).ToList();

    public async Task<DeviceRule?> AddRuleAsync(string network, string? name, TlsMode mode, CancellationToken ct = default)
    {
        DeviceRule? rule = null;
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                INSERT INTO device_rules (network, name, tls_mode) VALUES ($network, $name, $mode)
                ON CONFLICT (network) DO NOTHING RETURNING id
                """;
            name = string.IsNullOrWhiteSpace(name) ? null : name.Trim();
            command.With("$network", network).With("$name", name).With("$mode", mode.ToString());
            if (await command.ExecuteScalarAsync(ct) is long id)
            {
                rule = new DeviceRule(id, network, name, mode);
            }
        }

        Reload();
        return rule;
    }

    public Task<bool> DeleteRuleAsync(long id, CancellationToken ct = default) => DeleteAsync("device_rules", id, ct);

    public async Task SetDefaultModeAsync(TlsMode mode, CancellationToken ct = default)
    {
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                INSERT INTO settings (key, value) VALUES ($key, $value)
                ON CONFLICT (key) DO UPDATE SET value = excluded.value
                """;
            command.With("$key", DefaultModeKey).With("$value", mode.ToString());
            await command.ExecuteNonQueryAsync(ct);
        }

        Reload();
    }

    public Task<IReadOnlyList<HostListEntry>> ListAllowlistAsync(CancellationToken ct = default) =>
        ListHostsAsync("SELECT id, pattern, note, 'manual', created_at FROM tls_intercept_hosts ORDER BY pattern", ct);

    public Task<IReadOnlyList<HostListEntry>> ListPassthroughAsync(CancellationToken ct = default) =>
        ListHostsAsync("SELECT id, pattern, reason, source, created_at FROM tls_passthrough WHERE enabled = 1 ORDER BY pattern", ct);

    public Task<HostListEntry?> AddAllowlistAsync(BypassRule rule, string? note, CancellationToken ct = default) =>
        AddHostAsync("""
            INSERT INTO tls_intercept_hosts (pattern, note, created_at) VALUES ($pattern, $note, $now)
            ON CONFLICT (pattern) DO NOTHING RETURNING id
            """, rule, note, ct);

    public Task<HostListEntry?> AddPassthroughAsync(BypassRule rule, string? note, CancellationToken ct = default) =>
        AddHostAsync("""
            INSERT INTO tls_passthrough (pattern, source, reason, created_at, last_seen) VALUES ($pattern, 'manual', $note, $now, $now)
            ON CONFLICT (pattern) DO UPDATE SET enabled = 1, source = 'manual', reason = COALESCE(excluded.reason, reason)
            RETURNING id
            """, rule, note, ct);

    public Task<bool> DeleteAllowlistAsync(long id, CancellationToken ct = default) => DeleteAsync("tls_intercept_hosts", id, ct);

    public Task<bool> DeletePassthroughAsync(long id, CancellationToken ct = default) => DeleteAsync("tls_passthrough", id, ct);

    /// <summary>Rebuilds the in-memory snapshot from the database.</summary>
    public void Reload()
    {
        using var connection = _db.Open();

        var modes = new Dictionary<string, TlsMode?>(StringComparer.OrdinalIgnoreCase);
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT id, tls_mode FROM devices WHERE tls_mode IS NOT NULL";
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                modes[reader.GetString(0)] = ParseMode(reader.GetString(1));
            }
        }

        var rules = new List<(uint, uint, DeviceRule)>();
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT id, network, name, tls_mode FROM device_rules ORDER BY id";
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                var rule = new DeviceRule(reader.GetInt64(0), reader.GetString(1), reader.GetNullableString(2),
                    ParseMode(reader.GetString(3)) ?? TlsMode.Off);
                if (TryParseNetwork(rule.Network, out var network, out var mask))
                {
                    rules.Add((network, mask, rule));
                }
            }
        }

        var defaultMode = _options.DefaultMode;
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT value FROM settings WHERE key = $key";
            command.With("$key", DefaultModeKey);
            if (command.ExecuteScalar() is string value && ParseMode(value) is { } stored)
            {
                defaultMode = stored;
            }
        }

        _snapshot = new Snapshot(
            modes,
            rules,
            HostMatcher.FromPatterns(ReadPatterns(connection, "SELECT pattern FROM tls_intercept_hosts")),
            HostMatcher.FromPatterns(ReadPatterns(connection, "SELECT pattern FROM tls_passthrough WHERE enabled = 1")),
            defaultMode);
    }

    /// <summary>Normalises an IPv4 CIDR (or single address) for an IP rule.</summary>
    public static bool TryNormalizeNetwork(string? input, out string network, out string error)
    {
        network = "";
        if (!BypassRule.TryParse(input, out var rule, out error))
        {
            return false;
        }

        if (rule.Kind != BypassKind.Network)
        {
            error = "Enter an IPv4 address or network in CIDR form, e.g. 10.0.5.0/24.";
            return false;
        }

        network = rule.Pattern;
        return true;
    }

    private ResolvedDevice ResolveStored(string id, string? lastIp) => id switch
    {
        _ when id.StartsWith("user:", StringComparison.Ordinal) => Resolve(id[5..], 0, null),
        _ when id.StartsWith("port:", StringComparison.Ordinal) && int.TryParse(id[5..], out var port) => Resolve(null, port, null),
        _ when id.StartsWith("ip:", StringComparison.Ordinal) => Resolve(null, 0, id[3..]),
        _ => Resolve(null, 0, lastIp),
    };

    private static TlsMode? ParseMode(string? value) =>
        Enum.TryParse<TlsMode>(value, ignoreCase: true, out var mode) ? mode : null;

    private static IEnumerable<string> ReadPatterns(Microsoft.Data.Sqlite.SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        using var reader = command.ExecuteReader();
        var patterns = new List<string>();
        while (reader.Read())
        {
            patterns.Add(reader.GetString(0));
        }

        return patterns;
    }

    private async Task<IReadOnlyList<HostListEntry>> ListHostsAsync(string sql, CancellationToken ct)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await using var reader = await command.ExecuteReaderAsync(ct);
        var entries = new List<HostListEntry>();
        while (await reader.ReadAsync(ct))
        {
            entries.Add(new HostListEntry(reader.GetInt64(0), reader.GetString(1), reader.GetNullableString(2),
                reader.GetString(3), Database.FromUnixMs(reader.GetInt64(4))));
        }

        return entries;
    }

    private async Task<HostListEntry?> AddHostAsync(string sql, BypassRule rule, string? note, CancellationToken ct)
    {
        note = string.IsNullOrWhiteSpace(note) ? null : note.Trim();
        var now = _time.GetUtcNow();
        HostListEntry? entry = null;
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = sql;
            command.With("$pattern", rule.Pattern).With("$note", note).With("$now", Database.ToUnixMs(now));
            if (await command.ExecuteScalarAsync(ct) is long id)
            {
                entry = new HostListEntry(id, rule.Pattern, note, "manual", now);
            }
        }

        Reload();
        return entry;
    }

    // table is always a constant from this class, never user input.
    private async Task<bool> DeleteAsync(string table, long id, CancellationToken ct)
    {
        bool deleted;
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = $"DELETE FROM {table} WHERE id = $id";
            command.With("$id", id);
            deleted = await command.ExecuteNonQueryAsync(ct) > 0;
        }

        Reload();
        return deleted;
    }

    private static bool TryParseNetwork(string cidr, out uint network, out uint mask)
    {
        network = mask = 0;
        var slash = cidr.IndexOf('/');
        if (slash < 0 || !IPAddress.TryParse(cidr[..slash], out var address) ||
            address.AddressFamily != AddressFamily.InterNetwork || !int.TryParse(cidr[(slash + 1)..], out var prefix))
        {
            return false;
        }

        mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        var bytes = address.GetAddressBytes();
        network = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]) & mask;
        return true;
    }

    private sealed record Snapshot(
        IReadOnlyDictionary<string, TlsMode?> Modes,
        IReadOnlyList<(uint Network, uint Mask, DeviceRule Rule)> Rules,
        HostMatcher Allowlist,
        HostMatcher Passthrough,
        TlsMode DefaultMode)
    {
        public static readonly Snapshot Empty = new(
            new Dictionary<string, TlsMode?>(), [], HostMatcher.Empty, HostMatcher.Empty, TlsMode.Off);

        public DeviceRule? RuleFor(string ip)
        {
            if (!IPAddress.TryParse(ip, out var address) || address.AddressFamily != AddressFamily.InterNetwork)
            {
                return null;
            }

            var bytes = address.GetAddressBytes();
            var value = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);

            // Most specific network wins.
            return Rules.Where(r => (value & r.Mask) == r.Network).OrderByDescending(r => r.Mask).Select(r => r.Rule).FirstOrDefault();
        }
    }
}
