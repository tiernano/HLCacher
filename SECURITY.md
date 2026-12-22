# Security

## What HLCacher is built for

HLCacher is a homelab tool for a **trusted home network**. Keep that in mind
before deploying it:

- **No login.** Anyone who can reach port 8080 can read the request log
  (every URL your devices fetched), change settings, edit device modes and
  download the CA certificate.
- **Open proxy.** Port 3128 (and any TLS profile port) forwards for anyone
  who can reach it. Never publish these ports to the internet.
- **TLS interception is a man-in-the-middle by design.** It is off unless
  `HLCacher__Tls__Enabled=true`, and then only for devices you switch on
  and that trust the HLCacher CA. The CA's private key is in `/data/ca`
  (mode 0600) and is never served; anyone holding it can impersonate any
  HTTPS site to devices that trust it, so protect the `/data` volume and
  remove the CA from clients you stop using.
- Upstream certificates are always validated; when validation fails the
  connection is tunnelled so the client sees the real certificate.
- Requests with `Authorization` or cookies are never cached, and the
  request log stores URLs and metadata, never bodies or headers.
- Browser writes to the API (`POST`/`PUT`/`DELETE` under `/api`) are refused
  unless their `Origin` matches the dashboard's host, so a web page you visit
  can't change HLCacher's settings. This doesn't protect against DNS
  rebinding or against someone already on your network.

## Reporting a vulnerability

Please report security problems privately through GitHub: **Security →
Report a vulnerability** on this repository. Don't open a public issue for
them. This is a spare-time project, so expect a reply within a couple of
weeks rather than days.

Issues that follow from the design above (no login, open proxy on the LAN)
are known; reports that show a way past it, such as reaching loopback
targets, leaking the CA key or a cached credentialed response, or
intercepting a device that has interception off, are very welcome.
