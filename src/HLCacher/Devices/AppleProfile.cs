using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HLCacher.Devices;

/// <summary>
/// Builds an Apple configuration profile (.mobileconfig) holding the HLCacher CA, so iPhones and iPads can
/// install it from Safari. The profile is unsigned, so iOS labels it "Not Verified"; that is expected.
/// </summary>
public static class AppleProfile
{
    public const string ContentType = "application/x-apple-aspen-config";

    public static string Build(X509Certificate2 ca)
    {
        // UUIDs come from the certificate, so the same CA always gives the same profile and reinstalling
        // replaces it instead of adding a second copy. A new CA gets a new identifier.
        var hash = SHA256.HashData(ca.RawData);
        var profileUuid = UuidFrom(hash, 0);
        var certUuid = UuidFrom(hash, 16);
        var name = SecurityElement.Escape(ca.GetNameInfo(X509NameType.SimpleName, false));
        var data = Convert.ToBase64String(ca.RawData, Base64FormattingOptions.InsertLineBreaks);

        return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
              <key>PayloadContent</key>
              <array>
                <dict>
                  <key>PayloadCertificateFileName</key>
                  <string>hlcacher-ca.cer</string>
                  <key>PayloadContent</key>
                  <data>
            {data}
                  </data>
                  <key>PayloadDescription</key>
                  <string>Adds the HLCacher root certificate.</string>
                  <key>PayloadDisplayName</key>
                  <string>{name}</string>
                  <key>PayloadIdentifier</key>
                  <string>hlcacher.ca.{certUuid}</string>
                  <key>PayloadType</key>
                  <string>com.apple.security.root</string>
                  <key>PayloadUUID</key>
                  <string>{certUuid}</string>
                  <key>PayloadVersion</key>
                  <integer>1</integer>
                </dict>
              </array>
              <key>PayloadDescription</key>
              <string>Lets HLCacher decrypt and cache HTTPS for this device. After installing, turn on full trust in Settings &gt; General &gt; About &gt; Certificate Trust Settings.</string>
              <key>PayloadDisplayName</key>
              <string>HLCacher CA</string>
              <key>PayloadIdentifier</key>
              <string>hlcacher.profile.{profileUuid}</string>
              <key>PayloadRemovalDisallowed</key>
              <false/>
              <key>PayloadType</key>
              <string>Configuration</string>
              <key>PayloadUUID</key>
              <string>{profileUuid}</string>
              <key>PayloadVersion</key>
              <integer>1</integer>
            </dict>
            </plist>

            """;
    }

    private static string UuidFrom(byte[] hash, int offset)
    {
        var bytes = hash.AsSpan(offset, 16).ToArray();
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x50); // version 5-style (name-based, SHA)
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80); // RFC 4122 variant
        var hex = Convert.ToHexString(bytes);
        return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}";
    }
}
