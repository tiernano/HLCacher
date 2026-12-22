namespace HLCacher.Analytics;

/// <summary>
/// For values in log messages that come from a request or the settings form: line breaks become spaces, so a crafted
/// URL or storage path can't start what looks like a separate log entry.
/// </summary>
public static class LogSafe
{
    public static string? Text(string? value) => value?.ReplaceLineEndings(" ");

    public static string Url(Uri url) => url.ToString().ReplaceLineEndings(" ");
}
