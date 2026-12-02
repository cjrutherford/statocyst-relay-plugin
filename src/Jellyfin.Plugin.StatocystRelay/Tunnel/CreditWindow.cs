namespace Jellyfin.Plugin.StatocystRelay.Tunnel;

/// <summary>Credit window for the send direction of one stream.</summary>
internal sealed class CreditWindow
{
    private readonly object _gate = new();
    private int _avail;
    private bool _closed;
    private TaskCompletionSource? _waiter;

    public CreditWindow(int initial) => _avail = initial;

    public int Available
    {
        get { lock (_gate) { return _avail; } }
    }

    /// <summary>Waits for credit and takes min(n, available).</summary>
    public async ValueTask<int> AcquireAsync(int n, CancellationToken ct)
    {
        while (true)
        {
            Task wait;
            lock (_gate)
            {
                if (_closed)
                {
                    throw new IOException("stream closed");
                }

                if (_avail > 0)
                {
                    int take = Math.Min(n, _avail);
                    _avail -= take;
                    return take;
                }

                _waiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = _waiter.Task;
            }

            await wait.WaitAsync(ct).ConfigureAwait(false);
        }
    }

    public void Grant(int n)
    {
        TaskCompletionSource? w;
        lock (_gate)
        {
            _avail += n;
            w = _waiter;
            _waiter = null;
        }

        w?.TrySetResult();
    }

    public void Close()
    {
        TaskCompletionSource? w;
        lock (_gate)
        {
            _closed = true;
            w = _waiter;
            _waiter = null;
        }

        w?.TrySetResult();
    }
}
