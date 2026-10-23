using HLCacher.Storage;

namespace HLCacher.Pac;

public sealed record BypassEntry(long Id, string Pattern, BypassKind Kind, string? Note, DateTimeOffset CreatedAt);

/// <summary>
/// The persisted list of destinations that the PAC file sends DIRECT instead of through the proxy.
/// </summary>
public sealed class BypassStore
{
    /// <summary>Seeded on first run: things the proxy can't or shouldn't reach for the client.</summary>
    public static readonly IReadOnlyList<(string Pattern, string Note)> Defaults =
    [
        (BypassRule.PlainHostnamesToken, "Plain hostnames (no dots), e.g. nas"),
        ("localhost", "Loopback"),
        ("127.0.0.0/8", "Loopback"),
        ("::1", "IPv6 loopback"),
        ("10.0.0.0/8", "Private network"),
        ("172.16.0.0/12", "Private network"),
        ("192.168.0.0/16", "Private network"),
        ("169.254.0.0/16", "Link-local"),
        ("*.local", "mDNS / Bonjour"),
    ];

    private const string SeededKey = "bypass_seeded";

    private readonly Database _db;
    private readonly TimeProvider _time;

    public BypassStore(Database db, TimeProvider time)
    {
        _db = db;
        _time = time;
        SeedOnce();
    }

    public async Task<IReadOnlyList<BypassEntry>> ListAsync(CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, pattern, kind, note, created_at FROM bypass_entries ORDER BY id";

        var entries = new List<BypassEntry>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            entries.Add(new BypassEntry(
                reader.GetInt64(0),
                reader.GetString(1),
                Enum.Parse<BypassKind>(reader.GetString(2)),
                reader.GetNullableString(3),
                Database.FromUnixMs(reader.GetInt64(4))));
        }

        return entries;
    }

    /// <summary>Adds a rule; returns null when the same pattern is already in the list.</summary>
    public async Task<BypassEntry?> AddAsync(BypassRule rule, string? note, CancellationToken ct = default)
    {
        note = string.IsNullOrWhiteSpace(note) ? null : note.Trim();
        var now = _time.GetUtcNow();

        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO bypass_entries (pattern, kind, note, created_at) VALUES ($pattern, $kind, $note, $now)
            ON CONFLICT (pattern) DO NOTHING
            RETURNING id
            """;
        command.With("$pattern", rule.Pattern).With("$kind", rule.Kind.ToString()).With("$note", note)
            .With("$now", Database.ToUnixMs(now));

        var id = await command.ExecuteScalarAsync(ct);
        return id is long value ? new BypassEntry(value, rule.Pattern, rule.Kind, note, now) : null;
    }

    public async Task<bool> DeleteAsync(long id, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM bypass_entries WHERE id = $id";
        command.With("$id", id);
        return await command.ExecuteNonQueryAsync(ct) > 0;
    }

    /// <summary>Re-adds any default entries that were removed. Custom entries are kept.</summary>
    public async Task RestoreDefaultsAsync(CancellationToken ct = default)
    {
        foreach (var (pattern, note) in Defaults)
        {
            BypassRule.TryParse(pattern, out var rule, out _);
            await AddAsync(rule, note, ct);
        }
    }

    private void SeedOnce()
    {
        using var connection = _db.Open();
        using (var check = connection.CreateCommand())
        {
            check.CommandText = "SELECT 1 FROM settings WHERE key = $key";
            check.With("$key", SeededKey);
            if (check.ExecuteScalar() is not null)
            {
                return;
            }
        }

        RestoreDefaultsAsync().GetAwaiter().GetResult();

        using var mark = connection.CreateCommand();
        mark.CommandText = "INSERT INTO settings (key, value) VALUES ($key, '1')";
        mark.With("$key", SeededKey);
        mark.ExecuteNonQuery();
    }
}
