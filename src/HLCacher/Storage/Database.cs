using Microsoft.Data.Sqlite;

namespace HLCacher.Storage;

/// <summary>
/// The single SQLite database that holds the cache index and the request log.
/// </summary>
public sealed class Database
{
    private const string Schema = """
        PRAGMA journal_mode = WAL;

        CREATE TABLE IF NOT EXISTS cache_entries (
            key           TEXT PRIMARY KEY,
            url           TEXT NOT NULL,
            blob          TEXT NOT NULL,
            size          INTEGER NOT NULL,
            content_type  TEXT,
            etag          TEXT,
            last_modified TEXT,
            headers       TEXT NOT NULL,
            category      TEXT NOT NULL,
            stored_at     INTEGER NOT NULL,
            expires_at    INTEGER NOT NULL,
            last_access   INTEGER NOT NULL,
            hits          INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS ix_cache_entries_last_access ON cache_entries (last_access);

        CREATE TABLE IF NOT EXISTS requests (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            ts             INTEGER NOT NULL,
            source         TEXT NOT NULL,
            client_ip      TEXT,
            method         TEXT NOT NULL,
            host           TEXT NOT NULL,
            url            TEXT NOT NULL,
            status         INTEGER NOT NULL,
            cache_result   TEXT NOT NULL,
            category       TEXT NOT NULL,
            bytes_cache    INTEGER NOT NULL,
            bytes_upstream INTEGER NOT NULL,
            duration_ms    INTEGER NOT NULL,
            content_type   TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_requests_ts ON requests (ts);

        CREATE TABLE IF NOT EXISTS bypass_entries (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern    TEXT NOT NULL UNIQUE,
            kind       TEXT NOT NULL,
            note       TEXT,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tls_certificates (
            fingerprint TEXT PRIMARY KEY,
            subject     TEXT NOT NULL,
            issuer      TEXT NOT NULL,
            sans        TEXT NOT NULL,
            not_before  INTEGER NOT NULL,
            not_after   INTEGER NOT NULL,
            key_type    TEXT NOT NULL,
            sig_alg     TEXT NOT NULL,
            chain       TEXT NOT NULL,
            first_seen  INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS devices (
            id         TEXT PRIMARY KEY,
            name       TEXT,
            tls_mode   TEXT,
            ca_state   TEXT NOT NULL DEFAULT 'unknown',
            ca_state_at INTEGER,
            last_ip    TEXT,
            first_seen INTEGER NOT NULL,
            last_seen  INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS device_rules (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            network  TEXT NOT NULL UNIQUE,
            name     TEXT,
            tls_mode TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tls_intercept_hosts (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern    TEXT NOT NULL UNIQUE,
            note       TEXT,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tls_passthrough (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern    TEXT NOT NULL UNIQUE,
            source     TEXT NOT NULL,
            category   TEXT,
            reason     TEXT,
            devices    TEXT,
            hits       INTEGER NOT NULL DEFAULT 0,
            enabled    INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            last_seen  INTEGER NOT NULL,
            expires_at INTEGER,
            reenabled_by TEXT,
            reenabled_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS tls_hosts (
            host        TEXT PRIMARY KEY,
            fingerprint TEXT,
            validation  TEXT,
            tls_version TEXT,
            cipher      TEXT,
            source      TEXT NOT NULL,
            checked_at  INTEGER NOT NULL
        );
        """;

    // Columns added after the first release. SQLite has no ADD COLUMN IF NOT EXISTS, so they are added
    // to existing databases one by one.
    private static readonly (string Table, string Column, string Type)[] AddedColumns =
    [
        ("requests", "tls_sni", "TEXT"),
        ("requests", "tls_version", "TEXT"),
        ("requests", "tls_cipher", "TEXT"),
        ("requests", "tls_alpn", "TEXT"),
        ("requests", "tls_cert", "TEXT"),
        ("requests", "tls_validation", "TEXT"),
        ("requests", "tls_handshake_ms", "INTEGER"),
        ("requests", "device", "TEXT"),
        ("devices", "ca_state_at", "INTEGER"),
        ("tls_passthrough", "reenabled_by", "TEXT"),
        ("tls_passthrough", "reenabled_at", "INTEGER"),
    ];

    private readonly string _connectionString;

    public Database(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            DefaultTimeout = 30,
        }.ToString();

        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = Schema;
        command.ExecuteNonQuery();
        AddMissingColumns(connection);
    }

    public SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        return connection;
    }

    private static void AddMissingColumns(SqliteConnection connection)
    {
        foreach (var table in AddedColumns.Select(c => c.Table).Distinct())
        {
            var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var info = connection.CreateCommand())
            {
                info.CommandText = $"PRAGMA table_info({table})";
                using var reader = info.ExecuteReader();
                while (reader.Read())
                {
                    existing.Add(reader.GetString(1));
                }
            }

            foreach (var (_, column, type) in AddedColumns.Where(c => c.Table == table && !existing.Contains(c.Column)))
            {
                using var alter = connection.CreateCommand();
                alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {type}";
                alter.ExecuteNonQuery();
            }
        }
    }

    public static long ToUnixMs(DateTimeOffset value) => value.ToUnixTimeMilliseconds();

    public static DateTimeOffset FromUnixMs(long value) => DateTimeOffset.FromUnixTimeMilliseconds(value);
}

internal static class SqliteExtensions
{
    public static SqliteCommand With(this SqliteCommand command, string name, object? value)
    {
        command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }

    public static string? GetNullableString(this SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
}
