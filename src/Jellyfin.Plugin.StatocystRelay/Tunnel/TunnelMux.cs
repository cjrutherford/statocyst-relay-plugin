using System.Collections.Concurrent;
using System.Diagnostics;

namespace Jellyfin.Plugin.StatocystRelay.Tunnel;

/// <summary>Multiplexes <see cref="TunnelStream"/>s over one duplex frame transport (plugin side: accepts OPEN).</summary>
public sealed class TunnelMux
{
    private readonly Stream _transport;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<uint, TunnelStream> _streams = new();
    private readonly TimeSpan _pingInterval;
    private readonly int _maxStreams;
    private readonly CancellationTokenSource _cts = new();
    private long _lastRx = Stopwatch.GetTimestamp();

    private readonly object _rttGate = new();
    private readonly Queue<TimeSpan> _rtts = new();

    public TunnelMux(Stream transport, int maxStreams = 32, TimeSpan? pingInterval = null, MuxOptions? options = null)
    {
        Options = options ?? new MuxOptions();
        if (Options.InitialWindow < Frame.InitialWindow)
        {
            Options = Options with { InitialWindow = Frame.InitialWindow };
        }

        Budget = new WindowBudget(Options.TunnelWindowCap);
        _transport = transport;
        _maxStreams = maxStreams;
        _pingInterval = pingInterval ?? TimeSpan.FromSeconds(20);
    }

    /// <summary>Called for each peer-initiated stream (fire and forget).</summary>
    public Func<TunnelStream, Task>? OnStream { get; set; }

    /// <summary>Called for CTRL frames (JSON payload).</summary>
    public Action<byte[]>? OnCtrl { get; set; }

    public int StreamCount => _streams.Count;

    /// <summary>Gets the flow-control options.</summary>
    public MuxOptions Options { get; }

    internal WindowBudget Budget { get; }

    /// <summary>Gets the minimum of the recent ping round-trips, or zero if none was measured yet.</summary>
    public TimeSpan Rtt
    {
        get
        {
            lock (_rttGate)
            {
                return _rtts.Count == 0 ? TimeSpan.Zero : _rtts.Min();
            }
        }
    }

    private void AddRtt(TimeSpan d)
    {
        lock (_rttGate)
        {
            _rtts.Enqueue(d < TimeSpan.FromTicks(10) ? TimeSpan.FromTicks(10) : d);
            while (_rtts.Count > 16)
            {
                _rtts.Dequeue();
            }
        }
    }

    private Task SendPingAsync(CancellationToken ct)
    {
        var p = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(p, Stopwatch.GetTimestamp());
        return SendAsync(FrameType.Ping, 0, p, ct);
    }

    internal async Task SendAsync(FrameType type, uint id, byte[] payload, CancellationToken ct = default)
    {
        var bytes = Frame.Encode(type, id, payload);
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _transport.WriteAsync(bytes, ct).ConfigureAwait(false);
            await _transport.FlushAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            Close();
            throw;
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public Task SendHelloAsync(byte[] json) => SendAsync(FrameType.Hello, 0, json);

    public Task SendCtrlAsync(byte[] json) => SendAsync(FrameType.Ctrl, 0, json);

    /// <summary>Opens a stream towards the peer (used by tests; the broker does this in production).</summary>
    public async Task<TunnelStream> OpenAsync(string clientEndpoint, uint id)
    {
        var s = new TunnelStream(this, id, clientEndpoint);
        _streams[id] = s;
        await SendAsync(FrameType.Open, id, System.Text.Encoding.UTF8.GetBytes(clientEndpoint)).ConfigureAwait(false);
        s.Announce();
        return s;
    }

    internal void Remove(uint id)
    {
        if (_streams.TryRemove(id, out var s))
        {
            s.ReleaseWindow();
        }
    }

    public void Close()
    {
        if (_cts.IsCancellationRequested)
        {
            return;
        }

        _cts.Cancel();
        foreach (var s in _streams.Values)
        {
            s.Kill(new IOException("tunnel closed"));
        }

        _streams.Clear();
        try
        {
            _transport.Dispose();
        }
        catch (Exception)
        {
            // best effort
        }
    }

    /// <summary>Runs until the transport dies or ping times out.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        using var link = CancellationTokenSource.CreateLinkedTokenSource(ct, _cts.Token);
        var pinger = PingLoopAsync(link.Token);
        _ = RttLoopAsync(link.Token);
        try
        {
            while (true)
            {
                var f = await Frame.ReadAsync(_transport, link.Token).ConfigureAwait(false);
                if (f is null)
                {
                    break;
                }

                Interlocked.Exchange(ref _lastRx, Stopwatch.GetTimestamp());
                await HandleAsync(f.Value).ConfigureAwait(false);
            }
        }
        catch (Exception) when (link.IsCancellationRequested)
        {
        }
        finally
        {
            Close();
            link.Cancel();
            try
            {
                await pinger.ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
    }

    private async Task HandleAsync(Frame f)
    {
        switch (f.Type)
        {
            case FrameType.Ping:
                _ = SendAsync(FrameType.Pong, 0, f.Payload); // off the read loop: never block reading on a write
                break;
            case FrameType.Pong:
                if (f.Payload.Length == 8)
                {
                    long sent = System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(f.Payload);
                    AddRtt(Stopwatch.GetElapsedTime(sent));
                }

                break;
            case FrameType.Ctrl:
                OnCtrl?.Invoke(f.Payload);
                break;
            case FrameType.Hello:
                throw new InvalidDataException("unexpected HELLO");
            case FrameType.Open:
                if (OnStream is null || f.StreamId == 0 || _streams.ContainsKey(f.StreamId) || _streams.Count >= _maxStreams)
                {
                    await SendAsync(FrameType.Rst, f.StreamId, Array.Empty<byte>()).ConfigureAwait(false);
                    break;
                }

                var s = new TunnelStream(this, f.StreamId, System.Text.Encoding.UTF8.GetString(f.Payload));
                _streams[f.StreamId] = s;
                s.Announce();
                _ = Task.Run(() => OnStream(s));
                break;
            default:
                if (!_streams.TryGetValue(f.StreamId, out var st))
                {
                    break; // late frame for a finished stream
                }

                switch (f.Type)
                {
                    case FrameType.Data:
                        st.Deliver(f.Payload);
                        break;
                    case FrameType.End:
                        st.RemoteEnd();
                        break;
                    case FrameType.Rst:
                        st.Kill(new IOException("stream reset by peer"));
                        break;
                    case FrameType.Credit:
                        st.GrantCredit((int)Frame.ParseCredit(f.Payload));
                        break;
                }

                break;
        }
    }

    /// <summary>Probes the round trip right away (adaptive windows need it) and then every 2 seconds.</summary>
    private async Task RttLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
            do
            {
                await SendPingAsync(ct).ConfigureAwait(false);
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }
        catch (Exception)
        {
        }
    }

    private async Task PingLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(_pingInterval);
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (Stopwatch.GetElapsedTime(Interlocked.Read(ref _lastRx)) > _pingInterval * 3)
                {
                    Close();
                    return;
                }

                await SendPingAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
        }
    }
}
