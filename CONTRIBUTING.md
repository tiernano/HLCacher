# Contributing

Issues and pull requests are welcome. It's a homelab project maintained in
spare time, so replies may be slow.

## Build and test

You need the .NET 11 SDK (or just Docker).

```sh
dotnet build
dotnet test
HLCacher__DataPath=./data HLCacher__ProxyPort=13128 HLCacher__WebPort=18080 \
  dotnet run --project src/HLCacher
```

On macOS, three `TlsTests` fail natively because macOS .NET has no
server-side TLS 1.3. Run the tests in Docker instead:

```sh
docker run --rm -v "$PWD":/src:ro -v hlcacher-nuget:/root/.nuget/packages \
  -w /src mcr.microsoft.com/dotnet/sdk:11.0 dotnet test --artifacts-path /tmp/artifacts
```

The S3 tests skip unless a bucket is configured; `tests/garage/run-garage.sh`
starts a throwaway Garage and prints the variables they need. CI runs
everything, S3 included, and builds and smoke tests the Docker image.

## Pull requests

- Keep a PR to one change, with a short imperative title ("Cache Proxmox as
  an apt archive").
- Match the surrounding code: file-scoped namespaces, `sealed` classes,
  minimal APIs grouped in a `Map...()` extension per feature, comments that
  explain why.
- Schema changes go in the `CREATE TABLE IF NOT EXISTS` script in
  `Storage/Database.cs`, plus its `AddedColumns` list for existing databases.
- The dashboard is plain HTML/JS/CSS with no build step; support light and
  dark themes.
- Update README.md for anything user-visible (a new setting, client setup).

[docs/PLAN.md](docs/PLAN.md) and [docs/TLS-INTERCEPTION.md](docs/TLS-INTERCEPTION.md)
explain the architecture and the decisions behind it. Please read
[SECURITY.md](SECURITY.md) before changing anything around TLS, caching of
credentialed requests or what gets logged.
