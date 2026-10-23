# The SDK stage runs on the build machine's own platform and cross-compiles for the target (amd64 or arm64), so
# multi-platform images don't run dotnet under emulation.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG TARGETARCH
WORKDIR /src
COPY src/HLCacher/HLCacher.csproj src/HLCacher/
RUN dotnet restore src/HLCacher/HLCacher.csproj -a $TARGETARCH
COPY src/ src/
RUN dotnet publish src/HLCacher/HLCacher.csproj -c Release -a $TARGETARCH -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
# Ports come from HLCacher:ProxyPort / HLCacher:WebPort, not ASPNETCORE_HTTP_PORTS.
ENV ASPNETCORE_HTTP_PORTS= \
    HLCacher__DataPath=/data
RUN mkdir -p /data && chown $APP_UID /data
USER $APP_UID
VOLUME /data
EXPOSE 3128 8080
ENTRYPOINT ["dotnet", "HLCacher.dll"]
