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
        """;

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
    }

    public SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        return connection;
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
