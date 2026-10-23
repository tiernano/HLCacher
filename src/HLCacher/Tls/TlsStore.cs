using System.Collections.Concurrent;
using System.Text.Json;
using HLCacher.Storage;
using Microsoft.Data.Sqlite;

namespace HLCacher.Tls;

/// <summary>
/// Certificates seen on upstream TLS connections (stored once per fingerprint) and the latest TLS state per
/// host, which feed the Certificates page and the request details panel.
/// </summary>
public sealed class TlsStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly Database _db;
    private readonly TimeProvider _time;

    // Hosts recorded recently, so tunnels don't query SQLite on every connection to decide whether to probe.
    private readonly ConcurrentDictionary<string, DateTimeOffset> _checked = new(StringComparer.OrdinalIgnoreCase);

    public TlsStore(Database db, TimeProvider time)
    {
        _db = db;
        _time = time;
    }

    /// <summary>"host" for port 443, "host:port" otherwise; the key used for tls_hosts.</summary>
    public static string HostKey(string host, int port) => port == 443 ? host : $"{host}:{port}";

    /// <summary>Whether the host has no certificate on record newer than maxAge.</summary>
    public async Task<bool> NeedsCheckAsync(string hostKey, TimeSpan maxAge, CancellationToken ct = default)
    {
        var now = _time.GetUtcNow();
        if (_checked.TryGetValue(hostKey, out var last) && now - last < maxAge)
        {
            return false;
        }

        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT checked_at FROM tls_hosts WHERE host = $host";
        command.With("$host", hostKey);
        var result = await command.ExecuteScalarAsync(ct);
        if (result is long checkedAt)
        {
            _checked[hostKey] = Database.FromUnixMs(checkedAt);
            return now - Database.FromUnixMs(checkedAt) >= maxAge;
        }

        return true;
    }

    /// <summary>Records the latest TLS state of a host, and its certificate if there is one.</summary>
    public async Task RecordAsync(string hostKey, TlsSessionInfo session, CertificateDetails? certificate, string source, CancellationToken ct = default)
    {
        var now = _time.GetUtcNow();

        // checked_at only moves when the certificate was actually looked at; 0 means "never".
        var checkedNow = certificate is not null || session.Validation is not null;
        await using var connection = _db.Open();
        await using var transaction = connection.BeginTransaction();

        if (certificate is not null)
        {
            await using var insert = connection.CreateCommand();
            insert.CommandText = """
                INSERT OR IGNORE INTO tls_certificates
                    (fingerprint, subject, issuer, sans, not_before, not_after, key_type, sig_alg, chain, first_seen)
                VALUES ($fp, $subject, $issuer, $sans, $nb, $na, $key, $sig, $chain, $now)
                """;
            insert.With("$fp", certificate.Fingerprint)
                .With("$subject", certificate.Subject)
                .With("$issuer", certificate.Issuer)
                .With("$sans", JsonSerializer.Serialize(certificate.SubjectAlternativeNames, Json))
                .With("$nb", Database.ToUnixMs(certificate.NotBefore))
                .With("$na", Database.ToUnixMs(certificate.NotAfter))
                .With("$key", certificate.KeyType)
                .With("$sig", certificate.SignatureAlgorithm)
                .With("$chain", JsonSerializer.Serialize(certificate.Chain, Json))
                .With("$now", Database.ToUnixMs(now));
            await insert.ExecuteNonQueryAsync(ct);
        }

        // A tunnel without a certificate (TLS 1.3) must not wipe out the one a probe found.
        await using var upsert = connection.CreateCommand();
        upsert.CommandText = """
            INSERT INTO tls_hosts (host, fingerprint, validation, tls_version, cipher, source, checked_at)
            VALUES ($host, $fp, $validation, $version, $cipher, $source, $checked)
            ON CONFLICT (host) DO UPDATE SET
                fingerprint = COALESCE(excluded.fingerprint, fingerprint),
                validation  = COALESCE(excluded.validation, validation),
                tls_version = COALESCE(excluded.tls_version, tls_version),
                cipher      = COALESCE(excluded.cipher, cipher),
                source      = CASE WHEN excluded.fingerprint IS NULL THEN source ELSE excluded.source END,
                checked_at  = CASE WHEN $checked = 0 THEN checked_at ELSE $now END
            """;
        upsert.With("$host", hostKey)
            .With("$fp", certificate?.Fingerprint)
            .With("$validation", session.Validation)
            .With("$version", session.Version)
            .With("$cipher", session.CipherSuite)
            .With("$source", source)
            .With("$now", Database.ToUnixMs(now))
            .With("$checked", checkedNow ? Database.ToUnixMs(now) : 0);
        await upsert.ExecuteNonQueryAsync(ct);
        await transaction.CommitAsync(ct);

        if (checkedNow)
        {
            _checked[hostKey] = now;
        }
    }

    public async Task<TlsHostState?> GetHostAsync(string hostKey, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"{HostSelect} WHERE h.host = $host";
        command.With("$host", hostKey);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadHost(reader) : null;
    }

    /// <summary>Hosts for the Certificates page. filter: all, expiring (within 14 days), invalid, legacy (TLS 1.2 or older).</summary>
    public async Task<IReadOnlyList<TlsHostState>> ListHostsAsync(string? filter, int limit, CancellationToken ct = default)
    {
        var where = filter switch
        {
            "expiring" => "WHERE c.not_after < $soon",
            "invalid" => "WHERE h.validation IS NOT NULL AND h.validation <> 'ok'",
            "legacy" => "WHERE h.tls_version IS NOT NULL AND h.tls_version <> 'TLS 1.3'",
            _ => "",
        };
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"{HostSelect} {where} ORDER BY c.not_after IS NULL, c.not_after, h.host LIMIT $limit";
        command.With("$soon", Database.ToUnixMs(_time.GetUtcNow() + TimeSpan.FromDays(14))).With("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var hosts = new List<TlsHostState>();
        while (await reader.ReadAsync(ct))
        {
            hosts.Add(ReadHost(reader));
        }

        return hosts;
    }

    public async Task<CertificateDetails?> GetCertificateAsync(string fingerprint, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {CertificateColumns} FROM tls_certificates c WHERE c.fingerprint = $fp";
        command.With("$fp", fingerprint);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadCertificate(reader, 0) : null;
    }

    /// <summary>Number of known hosts per certificate issuer (organisation or common name).</summary>
    public async Task<IReadOnlyList<(string Issuer, long Hosts)>> GetIssuersAsync(int limit, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT c.issuer, COUNT(*) FROM tls_hosts h JOIN tls_certificates c ON c.fingerprint = h.fingerprint
            GROUP BY c.issuer ORDER BY COUNT(*) DESC LIMIT $limit
            """;
        command.With("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var issuers = new List<(string, long)>();
        while (await reader.ReadAsync(ct))
        {
            issuers.Add((reader.GetString(0), reader.GetInt64(1)));
        }

        return issuers;
    }

    private const string CertificateColumns =
        "c.fingerprint, c.subject, c.issuer, c.sans, c.not_before, c.not_after, c.key_type, c.sig_alg, c.chain";

    private const string HostSelect = $"""
        SELECT h.host, h.validation, h.tls_version, h.cipher, h.source, h.checked_at, {CertificateColumns}
        FROM tls_hosts h LEFT JOIN tls_certificates c ON c.fingerprint = h.fingerprint
        """;

    private static TlsHostState ReadHost(SqliteDataReader reader) => new(
        reader.GetString(0),
        reader.GetNullableString(1),
        reader.GetNullableString(2),
        reader.GetNullableString(3),
        reader.GetString(4),
        Database.FromUnixMs(reader.GetInt64(5)),
        reader.IsDBNull(6) ? null : ReadCertificate(reader, 6));

    private static CertificateDetails ReadCertificate(SqliteDataReader reader, int i) => new(
        reader.GetString(i),
        reader.GetString(i + 1),
        reader.GetString(i + 2),
        JsonSerializer.Deserialize<List<string>>(reader.GetString(i + 3), Json) ?? [],
        Database.FromUnixMs(reader.GetInt64(i + 4)),
        Database.FromUnixMs(reader.GetInt64(i + 5)),
        reader.GetString(i + 6),
        reader.GetString(i + 7),
        JsonSerializer.Deserialize<List<ChainElement>>(reader.GetString(i + 8), Json) ?? []);
}
