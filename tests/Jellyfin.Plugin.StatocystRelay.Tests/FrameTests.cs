using System.Text;
using Jellyfin.Plugin.StatocystRelay.Tunnel;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class FrameTests
{
    [Fact]
    public void WireLayoutMatchesDesign()
    {
        var b = Frame.Encode(FrameType.Open, 0x01020304, "ab"u8);
        Assert.Equal(new byte[] { 2, 1, 2, 3, 4, 0, 0, 0, 2, (byte)'a', (byte)'b' }, b);
    }

    [Fact]
    public async Task RoundTrip()
    {
        var ms = new MemoryStream();
        ms.Write(Frame.Encode(FrameType.Data, 7, "hello"u8));
        ms.Write(Frame.Encode(FrameType.Credit, 7, Frame.CreditPayload(65536)));
        ms.Position = 0;
        var f1 = await Frame.ReadAsync(ms, default);
        Assert.Equal(FrameType.Data, f1!.Value.Type);
        Assert.Equal("hello", Encoding.UTF8.GetString(f1.Value.Payload));
        var f2 = await Frame.ReadAsync(ms, default);
        Assert.Equal(65536u, Frame.ParseCredit(f2!.Value.Payload));
        Assert.Null(await Frame.ReadAsync(ms, default));
    }

    [Fact]
    public async Task RejectsBadFrames()
    {
        await Assert.ThrowsAsync<InvalidDataException>(() => Frame.ReadAsync(new MemoryStream(new byte[] { 99, 0, 0, 0, 1, 0, 0, 0, 0 }), default));
        await Assert.ThrowsAsync<InvalidDataException>(() => Frame.ReadAsync(new MemoryStream(new byte[] { 3, 0, 0, 0, 1, 0, 1, 0, 1 }), default));
        await Assert.ThrowsAsync<EndOfStreamException>(() => Frame.ReadAsync(new MemoryStream(new byte[] { 3, 0, 0, 0, 1, 0, 0, 0, 5, 1 }), default));
        Assert.Throws<ArgumentException>(() => Frame.Encode(FrameType.Data, 1, new byte[Frame.MaxPayload + 1]));
        Assert.Throws<InvalidDataException>(() => Frame.ParseCredit(new byte[] { 1 }));
    }
}
