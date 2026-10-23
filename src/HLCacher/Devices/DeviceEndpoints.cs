using HLCacher.Configuration;
using HLCacher.Pac;
using HLCacher.Tls;
using Microsoft.Extensions.Options;

namespace HLCacher.Devices;

public static class DeviceEndpoints
{
    public sealed record SetDeviceRequest(string? Name, TlsMode? Mode);

    public sealed record AddRuleRequest(string? Network, string? Name, TlsMode? Mode);

    public sealed record AddHostRequest(string? Pattern, string? Note);

    public sealed record SetDefaultModeRequest(TlsMode Mode);

    public sealed record UpdatePassthroughRequest(bool? Enabled, bool Keep);

    public static void MapDeviceApi(this IEndpointRouteBuilder app)
    {
        // The public CA certificate, for clients to install. The key is never served.
        app.MapGet("/ca.crt", (CertificateAuthority ca, IOptions<HLCacherOptions> options) =>
            options.Value.Tls.Enabled
                ? Results.Text(ca.CertificatePem, "application/x-x509-ca-cert")
                : Results.NotFound("TLS interception is off (HLCacher__Tls__Enabled), so there is no CA.\n"));
        app.MapGet("/ca.pem", (CertificateAuthority ca, IOptions<HLCacherOptions> options) =>
            options.Value.Tls.Enabled ? Results.Text(ca.CertificatePem, "application/x-pem-file") : Results.NotFound());

        // The same CA as an Apple configuration profile, which Safari on iPhone/iPad offers to install.
        app.MapGet("/ca.mobileconfig", (CertificateAuthority ca, IOptions<HLCacherOptions> options, HttpContext context) =>
        {
            if (!options.Value.Tls.Enabled)
            {
                return Results.NotFound("TLS interception is off (HLCacher__Tls__Enabled), so there is no CA.\n");
            }

            context.Response.Headers.ContentDisposition = "attachment; filename=\"hlcacher-ca.mobileconfig\"";
            return Results.Text(AppleProfile.Build(ca.Certificate), AppleProfile.ContentType);
        });

        var api = app.MapGroup("/api");

        api.MapGet("/tls", (DeviceStore devices, CertificateAuthority ca, IOptions<HLCacherOptions> options, HttpContext context) =>
        {
            var tls = options.Value.Tls;
            var certificate = tls.Enabled ? ca.Certificate : null;
            return new
            {
                tls.Enabled,
                DefaultMode = devices.DefaultMode,
                tls.AutoPassthrough,
                tls.SeedCategories,
                tls.LearnedExpiryDays,
                tls.Detection,
                ProfilePorts = tls.ProfilePorts.Select(p => new { Port = p.Key, Mode = p.Value }),
                ProxyPort = options.Value.ProxyPort,
                Ca = certificate is null ? null : new
                {
                    certificate.Subject,
                    NotAfter = new DateTimeOffset(certificate.NotAfter),
                    Fingerprint = CertificateDetails.FingerprintOf(certificate),
                    Url = $"{context.Request.Scheme}://{context.Request.Host}/ca.crt",
                    ProfileUrl = $"{context.Request.Scheme}://{context.Request.Host}/ca.mobileconfig",
                },
            };
        });

        api.MapPut("/tls/default-mode", async (SetDefaultModeRequest request, DeviceStore devices, CancellationToken ct) =>
        {
            await devices.SetDefaultModeAsync(request.Mode, ct);
            return Results.NoContent();
        });

        api.MapGet("/devices", async (DeviceStore devices, IOptions<HLCacherOptions> options, CancellationToken ct) =>
        {
            var list = await devices.ListDevicesAsync(ct);

            // Behind Docker's port publishing every client shows up as the bridge gateway. If the recent IP-only
            // devices all share one address, say so: per-device modes need usernames or profile ports there.
            var recent = list.Where(d => d.LastSeen > DateTimeOffset.UtcNow.AddHours(-24)).ToList();
            var ipDevices = recent.Where(d => d.Id.StartsWith("ip:", StringComparison.Ordinal)).ToList();
            var natSuspected = ipDevices.Count == 1 && recent.Count(d => d.Id.StartsWith("user:", StringComparison.Ordinal)) == 0 &&
                IsDockerGateway(ipDevices[0].LastIp);
            return new { Devices = list, Rules = devices.ListRules(), NatSuspected = natSuspected };
        });

        api.MapPut("/devices/{id}", async (string id, SetDeviceRequest request, DeviceStore devices, CancellationToken ct) =>
        {
            if (!IsDeviceId(id))
            {
                return Results.BadRequest(new { error = "Device ids look like user:name, port:3129 or ip:10.0.0.5." });
            }

            await devices.SetDeviceAsync(id, request.Name, request.Mode, ct);
            return Results.NoContent();
        });

        api.MapDelete("/devices/{id}", async (string id, DeviceStore devices, CancellationToken ct) =>
            await devices.DeleteDeviceAsync(id, ct) ? Results.NoContent() : Results.NotFound());

        api.MapPost("/devices/rules", async (AddRuleRequest request, DeviceStore devices, CancellationToken ct) =>
        {
            if (!DeviceStore.TryNormalizeNetwork(request.Network, out var network, out var error))
            {
                return Results.BadRequest(new { error });
            }

            var rule = await devices.AddRuleAsync(network, request.Name, request.Mode ?? TlsMode.Off, ct);
            return rule is null ? Results.Conflict(new { error = $"{network} already has a rule." }) : Results.Ok(rule);
        });

        api.MapDelete("/devices/rules/{id:long}", async (long id, DeviceStore devices, CancellationToken ct) =>
            await devices.DeleteRuleAsync(id, ct) ? Results.NoContent() : Results.NotFound());

        // Forget that a device doesn't trust the CA (after installing it), so its HTTPS is decrypted again.
        api.MapPost("/devices/{id}/retry", async (string id, DeviceStore devices, CancellationToken ct) =>
        {
            if (devices.CaStateOf(id) == CaStates.Unknown)
            {
                return Results.NotFound();
            }

            await devices.SetCaStateAsync(id, CaStates.Unknown, ct);
            return Results.NoContent();
        });

        MapHostList(api, "/tls/allowlist", async (d, ct) => await d.ListAllowlistAsync(ct), (d, r, n, ct) => d.AddAllowlistAsync(r, n, ct),
            (d, id, ct) => d.DeleteAllowlistAsync(id, ct));
        MapHostList(api, "/tls/passthrough", async (d, ct) => await d.ListPassthroughAsync(ct), (d, r, n, ct) => d.AddPassthroughAsync(r, n, ct),
            (d, id, ct) => d.DeletePassthroughAsync(id, ct));

        api.MapPut("/tls/passthrough/{id:long}", async (long id, UpdatePassthroughRequest request, DeviceStore devices, CancellationToken ct) =>
            await devices.UpdatePassthroughAsync(id, request.Enabled, request.Keep, ct) ? Results.NoContent() : Results.NotFound());

        // Recent failed handshakes still below the learning threshold, for adding a host by hand.
        api.MapGet("/tls/suspects", (PinningDetector pinning) => pinning.Suspects());
    }

    private static void MapHostList(
        RouteGroupBuilder api,
        string path,
        Func<DeviceStore, CancellationToken, Task<object>> list,
        Func<DeviceStore, BypassRule, string?, CancellationToken, Task<HostListEntry?>> add,
        Func<DeviceStore, long, CancellationToken, Task<bool>> delete)
    {
        api.MapGet(path, (DeviceStore devices, CancellationToken ct) => list(devices, ct));
        api.MapPost(path, async (AddHostRequest request, DeviceStore devices, CancellationToken ct) =>
        {
            if (!BypassRule.TryParse(request.Pattern, out var rule, out var error))
            {
                return Results.BadRequest(new { error });
            }

            if (rule.Kind == BypassKind.PlainHostnames || (rule.Kind == BypassKind.Network && !IsSingleAddress(rule)))
            {
                return Results.BadRequest(new { error = "Enter a host, *.domain, wildcard or single IP address." });
            }

            var entry = await add(devices, rule, request.Note, ct);
            return entry is null ? Results.Conflict(new { error = $"{rule.Pattern} is already in the list." }) : Results.Ok(entry);
        });
        api.MapDelete(path + "/{id:long}", async (long id, DeviceStore devices, CancellationToken ct) =>
            await delete(devices, id, ct) ? Results.NoContent() : Results.NotFound());
    }

    // A single IPv4 address parses as a /32 network rule, which is fine for a CONNECT to an IP.
    private static bool IsSingleAddress(BypassRule rule) => rule.Kind == BypassKind.Network && rule.Pattern.EndsWith("/32");

    private static bool IsDeviceId(string id) =>
        (id.StartsWith("user:", StringComparison.Ordinal) && ProxyUser.FromHeader(
            "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(id[5..] + ":"))) == id[5..])
        || (id.StartsWith("port:", StringComparison.Ordinal) && int.TryParse(id[5..], out _))
        || (id.StartsWith("ip:", StringComparison.Ordinal) && System.Net.IPAddress.TryParse(id[3..], out _));

    // Docker's default bridge gateways (172.17-31.0.1, 192.168.x.1) and OrbStack / Docker Desktop VM gateways.
    private static bool IsDockerGateway(string? ip) =>
        ip is not null && System.Net.IPAddress.TryParse(ip, out var address) && address.GetAddressBytes() is var b &&
        b.Length == 4 && ((b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || b[0] == 10) && b[3] == 1;
}
