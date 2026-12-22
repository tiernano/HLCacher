using HLCacher.Analytics;

namespace HLCacher.Tests;

public class LogSafeTests
{
    [Theory]
    [InlineData("s3.lan:3900/cache\r\n2026-12-22 info: fake entry", "s3.lan:3900/cache 2026-12-22 info: fake entry")]
    [InlineData("a\nb\rc\u2028d", "a b c d")]
    [InlineData("/data/cache", "/data/cache")]
    public void Text_replaces_line_breaks(string value, string expected) => Assert.Equal(expected, LogSafe.Text(value));

    [Fact]
    public void Text_keeps_null() => Assert.Null(LogSafe.Text(null));

    [Fact]
    public void Url_is_unchanged_when_it_has_no_line_breaks()
    {
        var url = new Uri("https://github.com/tiernano/HLCacher/releases/download/v1/a b.tar.gz");
        Assert.Equal(url.ToString(), LogSafe.Url(url));
    }
}
