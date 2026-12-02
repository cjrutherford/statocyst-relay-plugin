using System.Text;
using Jellyfin.Plugin.StatocystRelay.Http;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class HttpHeadTests
{
    private static byte[] B(string s) => Encoding.Latin1.GetBytes(s);

    [Fact]
    public void ParsesSimpleGet()
    {
        var h = HttpHeadParser.ParseRequest(B("GET /System/Info/Public?x=1 HTTP/1.1\r\nHost: a.tunnel.localtest\r\nRange: bytes=0-9\r\n\r\n"));
        Assert.Equal("GET", h.Method);
        Assert.Equal("/System/Info/Public?x=1", h.Target);
        Assert.Equal("bytes=0-9", h.Get("range"));
    }

    [Theory]
    [InlineData("CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n", 405)]
    [InlineData("GET http://evil/ HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET * HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET //evil/x HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a/../b HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a/%2e%2e/b HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a HTTP/1.1\r\n\r\n", 400)]
    [InlineData("GET /a HTTP/2.0\r\nHost: x\r\n\r\n", 505)]
    [InlineData("GET /a HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n", 400)]
    [InlineData("GET /a HTTP/1.1\r\nHost : x\r\n\r\n", 400)]
    [InlineData("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n", 400)]
    [InlineData("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", 400)]
    [InlineData("POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 501)]
    public void RejectsBadRequests(string raw, int status)
    {
        var ex = Assert.Throws<RelayHttpException>(() => HttpHeadParser.ParseRequest(B(raw)));
        Assert.Equal(status, ex.Status);
    }

    [Fact]
    public void EnforcesBasePath()
    {
        HttpHeadParser.ParseRequest(B("GET /jf/System/Info HTTP/1.1\r\nHost: x\r\n\r\n"), "/jf");
        HttpHeadParser.ParseRequest(B("GET /jf HTTP/1.1\r\nHost: x\r\n\r\n"), "/jf");
        var ex = Assert.Throws<RelayHttpException>(() => HttpHeadParser.ParseRequest(B("GET /jfx/a HTTP/1.1\r\nHost: x\r\n\r\n"), "/jf"));
        Assert.Equal(403, ex.Status);
        Assert.Throws<RelayHttpException>(() => HttpHeadParser.ParseRequest(B("GET /other HTTP/1.1\r\nHost: x\r\n\r\n"), "/jf"));
    }

    [Fact]
    public void RejectsOversizeHead()
    {
        var big = "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: " + new string('a', 17 * 1024) + "\r\n\r\n";
        Assert.Equal(431, Assert.Throws<RelayHttpException>(() => HttpHeadParser.ParseRequest(B(big))).Status);
    }

    [Fact]
    public void UpstreamRequestStripsHopByHopAndSpoofedForwarding()
    {
        var h = HttpHeadParser.ParseRequest(B(
            "GET /x HTTP/1.1\r\nHost: a.tunnel.localtest\r\nConnection: keep-alive, X-Secret\r\nX-Secret: 1\r\nKeep-Alive: 5\r\nTE: trailers\r\n" +
            "X-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nForwarded: for=6.6.6.6\r\nRange: bytes=5-\r\nAuthorization: MediaBrowser Token=\"t\"\r\n\r\n"));
        var text = Encoding.Latin1.GetString(HttpHeadParser.BuildUpstreamRequest(h, "203.0.113.7", h.Get("Host"), false));
        Assert.StartsWith("GET /x HTTP/1.1\r\n", text);
        Assert.DoesNotContain("6.6.6.6", text);
        Assert.DoesNotContain("X-Secret", text);
        Assert.DoesNotContain("Keep-Alive", text);
        Assert.DoesNotContain("TE:", text);
        Assert.Contains("Range: bytes=5-\r\n", text);
        Assert.Contains("Authorization: MediaBrowser", text);
        Assert.Contains("X-Forwarded-For: 203.0.113.7\r\n", text);
        Assert.Contains("X-Forwarded-Proto: https\r\n", text);
        Assert.Contains("X-Forwarded-Host: a.tunnel.localtest\r\n", text);
        Assert.Contains("Connection: close\r\n", text);
    }

    [Fact]
    public void ChunkedAndLengthDetection()
    {
        var c = HttpHeadParser.ParseRequest(B("POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"));
        Assert.True(c.IsChunked());
        var l = HttpHeadParser.ParseRequest(B("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\n\r\n"));
        Assert.Equal(12, l.ContentLength());
        Assert.Equal(-1, HttpHeadParser.FindHeadEnd("GET / HTTP/1.1\r\nHost: x\r\n"u8));
    }
}
