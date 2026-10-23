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

/// <param name="Source">seed, manual or learned.</param>
/// <param name="Devices">For learned entries, the devices whose failed handshakes taught it.</param>
/// <param name="Active">Enabled, in an enabled seed category and not expired: connections to it are tunnelled.</param>
public sealed record PassthroughEntry(
    long Id,
    string Pattern,
    string Source,
    string? Category,
    string? Reason,
    IReadOnlyList<string> Devices,
    bool Enabled,
    bool Active,
    DateTimeOffset CreatedAt,
    DateTimeOffset LastSeen,
    DateTimeOffset? ExpiresAt);

/// <summary>Whether a device trusts the HLCacher CA, as far as its handshakes show.</summary>
public static class CaStates
{
    public const string Unknown = "unknown";
    public const string Trusted = "trusted";
    public const string Untrusted = "untrusted";
}

public static class PassthroughSources
{
    public const string Seed = "seed";
    public const string Manual = "manual";
    public const string Learned = "learned";
}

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
    private readonly Lock _reloadLock = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _touched = new();
    private volatile Snapshot _snapshot = Snapshot.Empty;

    public DeviceStore(Database db, TimeProvider time, IOptions<HLCacherOptions> options)
    {
        _db = db;
        _time = time;
        _options = options.Value.Tls;
        SeedPassthrough();
        Reload();
    }

    public TlsMode DefaultMode => _snapshot.DefaultMode;

    public bool IsAllowlisted(string host) => _snapshot.Allowlist.Matches(host);

    public bool IsPassthrough(string host)
    {
        if (_time.GetUtcNow() >= _snapshot.NextExpiry)
        {
            Reload(); // an entry has expired since the last reload
        }

        return _snapshot.Passthrough.Matches(host);
    }

    public string CaStateOf(string deviceId)
    {
        if (!_snapshot.CaStates.TryGetValue(deviceId, out var ca))
        {
            return CaStates.Unknown;
        }

        // Only an intercepted handshake can show the CA has been installed since, and an untrusted device is never
        // intercepted, so the mark has to lapse for the device to get another chance.
        var retry = _options.Detection.UntrustedRetryMinutes;
        return ca.State == CaStates.Untrusted && retry > 0 && _time.GetUtcNow() - ca.At > TimeSpan.FromMinutes(retry)
            ? CaStates.Unknown
            : ca.State;
    }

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
                CaStateOf(id),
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

    public async Task<IReadOnlyList<PassthroughEntry>> ListPassthroughAsync(CancellationToken ct = default)
    {
        var now = _time.GetUtcNow();
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, pattern, source, category, reason, devices, enabled, created_at, last_seen, expires_at
            FROM tls_passthrough ORDER BY source = 'seed', pattern
            """;
        await using var reader = await command.ExecuteReaderAsync(ct);
        var entries = new List<PassthroughEntry>();
        while (await reader.ReadAsync(ct))
        {
            var source = reader.GetString(2);
            var category = reader.GetNullableString(3);
            var enabled = reader.GetInt64(6) != 0;
            DateTimeOffset? expires = reader.IsDBNull(9) ? null : Database.FromUnixMs(reader.GetInt64(9));
            entries.Add(new PassthroughEntry(
                reader.GetInt64(0),
                reader.GetString(1),
                source,
                category,
                reader.GetNullableString(4),
                ParseDevices(reader.GetNullableString(5)),
                enabled,
                enabled && IsActive(source, category, expires, now),
                Database.FromUnixMs(reader.GetInt64(7)),
                Database.FromUnixMs(reader.GetInt64(8)),
                expires));
        }

        return entries;
    }

    public Task<HostListEntry?> AddAllowlistAsync(BypassRule rule, string? note, CancellationToken ct = default) =>
        AddHostAsync("""
            INSERT INTO tls_intercept_hosts (pattern, note, created_at) VALUES ($pattern, $note, $now)
            ON CONFLICT (pattern) DO NOTHING RETURNING id
            """, rule, note, ct);

    public Task<HostListEntry?> AddPassthroughAsync(BypassRule rule, string? note, CancellationToken ct = default) =>
        AddHostAsync("""
            INSERT INTO tls_passthrough (pattern, source, reason, created_at, last_seen) VALUES ($pattern, 'manual', $note, $now, $now)
            ON CONFLICT (pattern) DO UPDATE SET enabled = 1, expires_at = NULL,
                source = CASE WHEN source = 'learned' THEN 'manual' ELSE source END, reason = COALESCE(excluded.reason, reason)
            RETURNING id
            """, rule, note, ct);

    public Task<bool> DeleteAllowlistAsync(long id, CancellationToken ct = default) => DeleteAsync("tls_intercept_hosts", id, ct);

    /// <summary>
    /// Removes a passthrough entry. Seeded entries are disabled instead, so the next start doesn't add them back.
    /// </summary>
    public async Task<bool> DeletePassthroughAsync(long id, CancellationToken ct = default)
    {
        bool changed;
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                UPDATE tls_passthrough SET enabled = 0 WHERE id = $id AND source = 'seed';
                DELETE FROM tls_passthrough WHERE id = $id AND source <> 'seed';
                """;
            command.With("$id", id);
            changed = await command.ExecuteNonQueryAsync(ct) > 0;
        }

        Reload();
        return changed;
    }

    /// <summary>Turns a passthrough entry on or off, and/or keeps a learned entry for good (it becomes manual).</summary>
    public async Task<bool> UpdatePassthroughAsync(long id, bool? enabled, bool keep, CancellationToken ct = default)
    {
        bool changed;
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                UPDATE tls_passthrough SET
                    enabled = COALESCE($enabled, enabled),
                    source = CASE WHEN $keep AND source = 'learned' THEN 'manual' ELSE source END,
                    expires_at = CASE WHEN $keep THEN NULL ELSE expires_at END
                WHERE id = $id
                """;
            command.With("$id", id).With("$enabled", enabled).With("$keep", keep);
            changed = await command.ExecuteNonQueryAsync(ct) > 0;
        }

        Reload();
        return changed;
    }

    /// <summary>
    /// Adds a host whose clients refused HLCacher's certificate, or notes another device on an existing entry.
    /// An entry the user disabled is turned back on: the host is evidently still pinned.
    /// </summary>
    public async Task LearnPassthroughAsync(string host, string reason, string deviceId, CancellationToken ct = default)
    {
        if (!BypassRule.TryParse(host, out var rule, out _))
        {
            return;
        }

        var now = _time.GetUtcNow();
        long? expires = _options.LearnedExpiryDays > 0 ? Database.ToUnixMs(now.AddDays(_options.LearnedExpiryDays)) : null;
        await using (var connection = _db.Open())
        {
            // The device list is merged in the statement itself, so two devices learning a host at once both stay in it.
            // Re-enabling an entry someone turned off records who did it, so RollBackLearnedAsync can turn it off again.
            await using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO tls_passthrough (pattern, source, reason, devices, created_at, last_seen, expires_at)
                VALUES ($pattern, 'learned', $reason, json_array($device), $now, $now, $expires)
                ON CONFLICT (pattern) DO UPDATE SET
                    enabled = 1,
                    reenabled_by = CASE WHEN enabled = 0 THEN $device ELSE reenabled_by END,
                    reenabled_at = CASE WHEN enabled = 0 THEN $now ELSE reenabled_at END,
                    devices = CASE
                        WHEN EXISTS (SELECT 1 FROM json_each(coalesce(devices, '[]')) WHERE value = $device) THEN devices
                        ELSE json_insert(coalesce(devices, '[]'), '$[#]', $device) END,
                    last_seen = excluded.last_seen,
                    reason = CASE WHEN source = 'learned' THEN excluded.reason ELSE reason END,
                    expires_at = CASE WHEN source = 'learned' THEN excluded.expires_at ELSE expires_at END
                """;
            command.With("$pattern", rule.Pattern)
                .With("$reason", reason)
                .With("$device", deviceId)
                .With("$now", Database.ToUnixMs(now))
                .With("$expires", expires);
            await command.ExecuteNonQueryAsync(ct);
        }

        Reload();
    }

    /// <summary>
    /// Undoes what a device taught since a time: removes the entries learned from it alone, takes it off the others'
    /// device lists, and turns back off entries it re-enabled. Used when the device turns out not to trust the CA at
    /// all, so its failures said nothing about pinning.
    /// </summary>
    public async Task<int> RollBackLearnedAsync(string deviceId, DateTimeOffset since, CancellationToken ct = default)
    {
        int removed;
        await using (var connection = _db.Open())
        await using (var transaction = connection.BeginTransaction())
        {
            // Entries someone had turned off that this device turned back on go off again.
            await using (var reenabled = connection.CreateCommand())
            {
                reenabled.CommandText = """
                    UPDATE tls_passthrough SET enabled = 0, reenabled_by = NULL, reenabled_at = NULL
                    WHERE reenabled_by = $device AND reenabled_at >= $since
                    """;
                reenabled.With("$device", deviceId).With("$since", Database.ToUnixMs(since));
                await reenabled.ExecuteNonQueryAsync(ct);
            }

            // It also leaves the device lists of entries learned in the window (from it alone: deleted below).
            await using (var unlist = connection.CreateCommand())
            {
                unlist.CommandText = """
                    UPDATE tls_passthrough
                    SET devices = (SELECT json_group_array(value) FROM json_each(devices) WHERE value <> $device)
                    WHERE last_seen >= $since AND EXISTS (SELECT 1 FROM json_each(coalesce(devices, '[]')) WHERE value = $device)
                    """;
                unlist.With("$device", deviceId).With("$since", Database.ToUnixMs(since));
                await unlist.ExecuteNonQueryAsync(ct);
            }

            await using (var delete = connection.CreateCommand())
            {
                delete.CommandText = """
                    DELETE FROM tls_passthrough
                    WHERE source = 'learned' AND devices = '[]' AND created_at >= $since
                    """;
                delete.With("$since", Database.ToUnixMs(since));
                removed = await delete.ExecuteNonQueryAsync(ct);
            }

            await transaction.CommitAsync(ct);
        }

        Reload();
        return removed;
    }

    public async Task SetCaStateAsync(string deviceId, string state, CancellationToken ct = default)
    {
        var now = Database.ToUnixMs(_time.GetUtcNow());
        await using (var connection = _db.Open())
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                INSERT INTO devices (id, ca_state, ca_state_at, first_seen, last_seen) VALUES ($id, $state, $now, $now, $now)
                ON CONFLICT (id) DO UPDATE SET ca_state = excluded.ca_state, ca_state_at = excluded.ca_state_at
                """;
            command.With("$id", deviceId).With("$state", state).With("$now", now);
            await command.ExecuteNonQueryAsync(ct);
        }

        Reload();
    }

    /// <summary>Rebuilds the in-memory snapshot from the database.</summary>
    public void Reload()
    {
        // Serialised so a slower reload can't publish an older snapshot over a newer one.
        lock (_reloadLock)
        {
            ReloadLocked();
        }
    }

    private void ReloadLocked()
    {
        using var connection = _db.Open();

        var modes = new Dictionary<string, TlsMode?>(StringComparer.OrdinalIgnoreCase);
        var caStates = new Dictionary<string, (string, DateTimeOffset)>(StringComparer.OrdinalIgnoreCase);
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT id, tls_mode, ca_state, ca_state_at FROM devices WHERE tls_mode IS NOT NULL OR ca_state <> 'unknown'
                """;
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                if (ParseMode(reader.GetNullableString(1)) is { } mode)
                {
                    modes[reader.GetString(0)] = mode;
                }

                // Marks from before ca_state_at existed count as old, so they're retried straight away.
                caStates[reader.GetString(0)] = (reader.GetString(2), Database.FromUnixMs(reader.IsDBNull(3) ? 0 : reader.GetInt64(3)));
            }
        }

        var now = _time.GetUtcNow();
        var passthrough = new List<string>();
        var nextExpiry = DateTimeOffset.MaxValue;
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT pattern, source, category, expires_at FROM tls_passthrough WHERE enabled = 1";
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                var expires = reader.IsDBNull(3) ? (DateTimeOffset?)null : Database.FromUnixMs(reader.GetInt64(3));
                if (IsActive(reader.GetString(1), reader.GetNullableString(2), expires, now))
                {
                    passthrough.Add(reader.GetString(0));
                    if (expires < nextExpiry)
                    {
                        nextExpiry = expires.Value;
                    }
                }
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
            HostMatcher.FromPatterns(passthrough),
            caStates,
            defaultMode,
            nextExpiry);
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

    // The last IP takes part, so IP rules and the IP device's own mode show as they apply at runtime.
    private ResolvedDevice ResolveStored(string id, string? lastIp) => id switch
    {
        _ when id.StartsWith("user:", StringComparison.Ordinal) => Resolve(id[5..], 0, lastIp),
        _ when id.StartsWith("port:", StringComparison.Ordinal) && int.TryParse(id[5..], out var port) => Resolve(null, port, lastIp),
        _ when id.StartsWith("ip:", StringComparison.Ordinal) => Resolve(null, 0, id[3..]),
        _ => Resolve(null, 0, lastIp),
    };

    private bool IsActive(string source, string? category, DateTimeOffset? expires, DateTimeOffset now) =>
        (expires is null || expires > now) &&
        (source != PassthroughSources.Seed || _options.SeedCategories is null ||
            _options.SeedCategories.Contains(category, StringComparer.OrdinalIgnoreCase));

    private static IReadOnlyList<string> ParseDevices(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return [];
        }

        try
        {
            return System.Text.Json.JsonSerializer.Deserialize<string[]>(json) ?? [];
        }
        catch (System.Text.Json.JsonException)
        {
            return [];
        }
    }

    /// <summary>
    /// Adds the shipped seed list (Tls/passthrough-seeds.json) to the passthrough table. Existing patterns are
    /// left alone, so an entry the user disabled or changed stays that way.
    /// </summary>
    private void SeedPassthrough()
    {
        using var stream = typeof(DeviceStore).Assembly.GetManifestResourceStream("passthrough-seeds.json");
        if (stream is null)
        {
            return;
        }

        using var document = System.Text.Json.JsonDocument.Parse(stream);
        var now = Database.ToUnixMs(_time.GetUtcNow());
        using var connection = _db.Open();
        using var transaction = connection.BeginTransaction();
        foreach (var category in document.RootElement.EnumerateObject().Where(c => c.Value.ValueKind == System.Text.Json.JsonValueKind.Array))
        {
            foreach (var pattern in category.Value.EnumerateArray().Select(p => p.GetString()))
            {
                if (!BypassRule.TryParse(pattern, out var rule, out _))
                {
                    continue;
                }

                using var command = connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText = """
                    INSERT INTO tls_passthrough (pattern, source, category, reason, created_at, last_seen)
                    VALUES ($pattern, 'seed', $category, 'known to pin certificates', $now, $now)
                    ON CONFLICT (pattern) DO NOTHING
                    """;
                command.With("$pattern", rule.Pattern).With("$category", category.Name).With("$now", now);
                command.ExecuteNonQuery();
            }
        }

        transaction.Commit();
    }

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
        IReadOnlyDictionary<string, (string State, DateTimeOffset At)> CaStates,
        TlsMode DefaultMode,
        DateTimeOffset NextExpiry)
    {
        public static readonly Snapshot Empty = new(
            new Dictionary<string, TlsMode?>(), [], HostMatcher.Empty, HostMatcher.Empty, new Dictionary<string, (string, DateTimeOffset)>(),
            TlsMode.Off, DateTimeOffset.MaxValue);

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
