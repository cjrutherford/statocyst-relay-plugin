namespace Jellyfin.Plugin.StatocystRelay.Tunnel;

/// <summary>One flow-controlled duplex stream of the tunnel, exposed as a <see cref="Stream"/>.</summary>
public sealed class TunnelStream : Stream
{
    private readonly TunnelMux _mux;
    private readonly CreditWindow _sendWin = new(Frame.InitialWindow);
    private readonly object _gate = new();
    private readonly Queue<byte[]> _queue = new();
    private TaskCompletionSource? _readWaiter;
    private int _offset;
    private int _window;
    private readonly WindowTuner? _tuner;
    private int _buffered;
    private int _pending;
    private bool _eof;
    private bool _localEnd;
    private Exception? _error;

    internal TunnelStream(TunnelMux mux, uint id, string clientEndpoint)
    {
        _mux = mux;
        Id = id;
        ClientEndpoint = clientEndpoint;
        _window = mux.Options.InitialWindow;
        mux.Budget.ReserveUpTo(_window);
        if (mux.Options.MaxWindow > _window)
        {
            _tuner = new WindowTuner(mux.Options.MaxWindow, () => mux.Rtt);
        }
    }

    /// <summary>Gets the current receive window of this stream.</summary>
    public int Window
    {
        get { lock (_gate) { return _window; } }
    }

    /// <summary>Tells the peer about any initial window above the wire baseline.</summary>
    internal void Announce()
    {
        int extra = _window - Frame.InitialWindow;
        if (extra > 0)
        {
            _ = _mux.SendAsync(FrameType.Credit, Id, Frame.CreditPayload((uint)extra));
        }
    }

    /// <summary>Gives this stream's window back to the tunnel budget (once).</summary>
    internal void ReleaseWindow()
    {
        int w;
        lock (_gate)
        {
            w = _window;
            _window = 0;
        }

        if (w > 0)
        {
            _mux.Budget.Release(w);
        }
    }

    /// <summary>Gets the stream id.</summary>
    public uint Id { get; }

    /// <summary>Gets the client "ip:port" carried by OPEN.</summary>
    public string ClientEndpoint { get; }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    internal int SendWindowAvailable => _sendWin.Available;

    internal void Deliver(byte[] data)
    {
        lock (_gate)
        {
            if (_buffered + data.Length > _window)
            {
                _error = new IOException("peer exceeded window");
                _ = _mux.SendAsync(FrameType.Rst, Id, System.Text.Encoding.UTF8.GetBytes("window"));
            }
            else
            {
                _queue.Enqueue(data);
                _buffered += data.Length;
                if (_tuner is not null && _tuner.OnBytes(data.Length, _window, System.Diagnostics.Stopwatch.GetTimestamp()) is var target && target > _window)
                {
                    int got = _mux.Budget.ReserveUpTo(target - _window);
                    if (got > 0)
                    {
                        _window += got;
                        _ = _mux.SendAsync(FrameType.Credit, Id, Frame.CreditPayload((uint)got));
                    }
                }
            }
        }

        Wake();
    }

    internal void RemoteEnd()
    {
        lock (_gate)
        {
            _eof = true;
        }

        Wake();
        MaybeFinish();
    }

    // Both directions ended and everything received was read: forget the stream (frees a MaxStreams slot and its window).
    private void MaybeFinish()
    {
        bool done;
        lock (_gate)
        {
            done = _localEnd && _eof && _queue.Count == 0;
        }

        if (done)
        {
            ReleaseWindow();
            _mux.Remove(Id);
        }
    }

    internal void Kill(Exception err)
    {
        lock (_gate)
        {
            _error ??= err;
        }

        _sendWin.Close();
        Wake();
        ReleaseWindow();
        _mux.Remove(Id);
    }

    internal void GrantCredit(int n) => _sendWin.Grant(n);

    private void Wake()
    {
        TaskCompletionSource? w;
        lock (_gate)
        {
            w = _readWaiter;
            _readWaiter = null;
        }

        w?.TrySetResult();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (buffer.Length == 0)
        {
            return 0;
        }

        while (true)
        {
            Task wait;
            int grant = 0;
            lock (_gate)
            {
                if (_queue.Count > 0)
                {
                    int n = 0;
                    while (n < buffer.Length && _queue.Count > 0)
                    {
                        var head = _queue.Peek();
                        int c = Math.Min(buffer.Length - n, head.Length - _offset);
                        head.AsMemory(_offset, c).CopyTo(buffer[n..]);
                        n += c;
                        _offset += c;
                        if (_offset == head.Length)
                        {
                            _queue.Dequeue();
                            _offset = 0;
                        }
                    }

                    _buffered -= n;
                    _pending += n;
                    if (_pending >= _window / 4)
                    {
                        grant = _pending;
                        _pending = 0;
                    }

                    if (grant > 0)
                    {
                        _ = _mux.SendAsync(FrameType.Credit, Id, Frame.CreditPayload((uint)grant));
                    }

                    if (_queue.Count == 0 && _eof && _localEnd)
                    {
                        _ = Task.Run(MaybeFinish); // outside the lock
                    }

                    return n;
                }

                if (_error != null)
                {
                    throw new IOException("tunnel stream failed", _error);
                }

                if (_eof)
                {
                    return 0;
                }

                _readWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = _readWaiter.Task;
            }

            await wait.WaitAsync(ct).ConfigureAwait(false);
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        while (buffer.Length > 0)
        {
            lock (_gate)
            {
                if (_error != null)
                {
                    throw new IOException("tunnel stream failed", _error);
                }

                if (_localEnd)
                {
                    throw new IOException("write after END");
                }
            }

            int want = Math.Min(buffer.Length, Frame.MaxData);
            int n = await _sendWin.AcquireAsync(want, ct).ConfigureAwait(false);
            await _mux.SendAsync(FrameType.Data, Id, buffer.Slice(0, n).ToArray(), ct).ConfigureAwait(false);
            buffer = buffer[n..];
        }
    }

    /// <summary>Half-closes the stream (END).</summary>
    public async Task CloseWriteAsync()
    {
        lock (_gate)
        {
            if (_localEnd)
            {
                return;
            }

            _localEnd = true;
        }

        await _mux.SendAsync(FrameType.End, Id, Array.Empty<byte>()).ConfigureAwait(false);
        MaybeFinish();
    }

    /// <summary>Aborts the stream (RST).</summary>
    public async Task ResetAsync(string reason)
    {
        await _mux.SendAsync(FrameType.Rst, Id, System.Text.Encoding.UTF8.GetBytes(reason)).ConfigureAwait(false);
        Kill(new IOException("reset locally: " + reason));
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _ = CloseWriteAsync();
        }

        base.Dispose(disposing);
    }
}
