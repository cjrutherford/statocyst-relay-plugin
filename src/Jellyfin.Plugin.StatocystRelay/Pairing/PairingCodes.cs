using System.Security.Cryptography;

namespace Jellyfin.Plugin.StatocystRelay.Pairing;

/// <summary>One displayed pairing code: 4-char lookup + 6-char secret, single-use, 10-minute expiry, 5 attempts.</summary>
public sealed class PairingCode
{
    /// <summary>Crockford base32 alphabet (no I, L, O, U).</summary>
    public const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>Lifecycle state.</summary>
    public enum CodeState
    {
        Active,
        Consumed,
        Locked,
        Expired,
    }

    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;
    private readonly int _max;
    private int _attempts;
    private CodeState _state = CodeState.Active;

    /// <summary>Initializes a new instance of the <see cref="PairingCode"/> class.</summary>
    /// <param name="lookup">4-character lookup part.</param>
    /// <param name="secret">6-character secret part.</param>
    /// <param name="clock">Clock.</param>
    /// <param name="ttl">Lifetime.</param>
    /// <param name="maxAttempts">Attempts before the code locks.</param>
    public PairingCode(string lookup, string secret, Func<DateTimeOffset> clock, TimeSpan ttl, int maxAttempts)
    {
        Lookup = lookup;
        Secret = secret;
        _clock = clock;
        _max = maxAttempts;
        ExpiresAt = clock() + ttl;
    }

    /// <summary>Gets the 4-character lookup part.</summary>
    public string Lookup { get; }

    /// <summary>Gets the 6-character secret part (PAKE password; never leaves the plugin).</summary>
    public string Secret { get; }

    /// <summary>Gets the code as shown to the admin, XXXX-XXXXXX.</summary>
    public string Display => Lookup + "-" + Secret;

    /// <summary>Gets the expiry instant.</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>Gets the number of attempts started.</summary>
    public int Attempts
    {
        get { lock (_gate) { return _attempts; } }
    }

    /// <summary>Gets the attempts still available.</summary>
    public int AttemptsLeft
    {
        get { lock (_gate) { return Math.Max(0, _max - _attempts); } }
    }

    /// <summary>Gets the state, applying expiry.</summary>
    public CodeState State
    {
        get { lock (_gate) { return Refresh(); } }
    }

    /// <summary>
    /// Called when message 1 arrives, before any crypto. Spends an attempt even if the peer disconnects. The last allowed
    /// attempt locks the code (it may still finish).
    /// </summary>
    /// <returns>False if the code can no longer be tried.</returns>
    public bool TryBeginAttempt()
    {
        lock (_gate)
        {
            if (Refresh() != CodeState.Active)
            {
                return false;
            }

            if (++_attempts >= _max)
            {
                _state = CodeState.Locked;
            }

            return true;
        }
    }

    /// <summary>Burns the code after a confirmed success. Rejects a second concurrent winner.</summary>
    /// <returns>True for the single winner.</returns>
    public bool TryConsume()
    {
        lock (_gate)
        {
            if (Refresh() is CodeState.Consumed or CodeState.Expired)
            {
                return false;
            }

            _state = CodeState.Consumed;
            return true;
        }
    }

    private CodeState Refresh()
    {
        if (_state == CodeState.Active && _clock() > ExpiresAt)
        {
            _state = CodeState.Expired;
        }

        return _state;
    }
}

/// <summary>Holds the current pairing code and rotates it on lock, expiry, consumption or request.</summary>
public sealed class PairingCodeManager
{
    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;
    private readonly TimeSpan _ttl;
    private readonly int _max;
    private PairingCode _current;
    private DateTimeOffset _armedUntil = DateTimeOffset.MinValue;
    private DateTimeOffset _cooldownUntil = DateTimeOffset.MinValue;
    private int _lockouts;
    private readonly Queue<DateTimeOffset> _assertionAttempts = new();
    private int _assertionFailures;

    /// <summary>Assertion attempts allowed per minute (OT pairing mode).</summary>
    public const int AssertionsPerMinute = 10;

    /// <summary>Consecutive failed assertions that trigger the same cooldown a locked CPace code does.</summary>
    public const int AssertionFailuresBeforeLockout = 5;

    /// <summary>Initializes a new instance of the <see cref="PairingCodeManager"/> class.</summary>
    /// <param name="clock">Clock (tests).</param>
    /// <param name="ttl">Code lifetime (default 10 minutes).</param>
    /// <param name="maxAttempts">Attempts per code (default 5).</param>
    public PairingCodeManager(Func<DateTimeOffset>? clock = null, TimeSpan? ttl = null, int maxAttempts = 5)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _ttl = ttl ?? TimeSpan.FromMinutes(10);
        _max = maxAttempts;
        _current = Create();
    }

    /// <summary>
    /// Gets or sets a value indicating whether attempts are only accepted while an administrator has armed pairing
    /// (viewing or rotating the code). Production enables this so an idle server accepts no guesses at all.
    /// </summary>
    public bool RequireArming { get; set; }

    /// <summary>Gets the number of code lockouts since the last successful pairing.</summary>
    public int Lockouts
    {
        get { lock (_gate) { return _lockouts; } }
    }

    /// <summary>Marks pairing as actively wanted by an administrator for one code lifetime.</summary>
    public void Arm()
    {
        lock (_gate)
        {
            _armedUntil = _clock() + _ttl;
        }
    }

    /// <summary>Gets how many codes have been generated (including the first).</summary>
    public int Generation { get; private set; } = 1;

    /// <summary>Gets the code to display; rotates first if the current one is no longer usable.</summary>
    public PairingCode Current
    {
        get
        {
            lock (_gate)
            {
                if (_current.State != PairingCode.CodeState.Active)
                {
                    Rotate();
                }

                return _current;
            }
        }
    }

    /// <summary>Generates a new code unconditionally (admin "New code").</summary>
    /// <returns>The new code.</returns>
    public PairingCode Rotate()
    {
        lock (_gate)
        {
            _current = Create();
            Generation++;
            return _current;
        }
    }

    /// <summary>Starts an attempt on the current code (counted before any crypto). Rotates when this attempt locks the code.</summary>
    /// <returns>The code the attempt runs against, or null if none is available.</returns>
    public PairingCode? BeginAttempt()
    {
        lock (_gate)
        {
            var now = _clock();
            if ((RequireArming && now > _armedUntil) || now < _cooldownUntil)
            {
                return null;
            }

            var code = Current;
            if (!code.TryBeginAttempt())
            {
                return null;
            }

            if (code.State == PairingCode.CodeState.Locked)
            {
                // A locked code means someone burned the whole attempt budget. Rotating alone would hand out a fresh
                // budget forever, so back off exponentially (30 s, 1 min, ... capped at 1 h) and disarm.
                _lockouts++;
                _cooldownUntil = now + TimeSpan.FromSeconds(Math.Min(3600, 30 * Math.Pow(2, Math.Min(_lockouts - 1, 7))));
                _armedUntil = DateTimeOffset.MinValue;
                Rotate();
            }

            return code;
        }
    }

    /// <summary>
    /// Starts an OT-mode (pairing assertion) attempt. Shares the CPace cooldown, so a lockout in either mode pauses both, and adds a
    /// per-minute cap. Needs no arming: the app pairs by itself after sign-in.
    /// </summary>
    /// <returns>False if the attempt is refused (cooldown or too many attempts).</returns>
    public bool TryBeginAssertionAttempt()
    {
        lock (_gate)
        {
            var now = _clock();
            if (now < _cooldownUntil)
            {
                return false;
            }

            while (_assertionAttempts.Count > 0 && now - _assertionAttempts.Peek() >= TimeSpan.FromMinutes(1))
            {
                _assertionAttempts.Dequeue();
            }

            if (_assertionAttempts.Count >= AssertionsPerMinute)
            {
                return false;
            }

            _assertionAttempts.Enqueue(now);
            return true;
        }
    }

    /// <summary>Records a rejected assertion; repeated failures start the shared exponential cooldown.</summary>
    public void AssertionFailed()
    {
        lock (_gate)
        {
            if (++_assertionFailures >= AssertionFailuresBeforeLockout)
            {
                _assertionFailures = 0;
                _lockouts++;
                _cooldownUntil = _clock() + TimeSpan.FromSeconds(Math.Min(3600, 30 * Math.Pow(2, Math.Min(_lockouts - 1, 7))));
            }
        }
    }

    /// <summary>Records an accepted assertion (clears the failure streak and lockout count).</summary>
    public void AssertionSucceeded()
    {
        lock (_gate)
        {
            _assertionFailures = 0;
            _lockouts = 0;
        }
    }

    /// <summary>Consumes <paramref name="code"/> after confirmation succeeded, then rotates.</summary>
    /// <param name="code">The code the attempt ran against.</param>
    /// <returns>True if this session won.</returns>
    public bool Consume(PairingCode code)
    {
        lock (_gate)
        {
            if (!code.TryConsume())
            {
                return false;
            }

            _lockouts = 0;
            _armedUntil = DateTimeOffset.MinValue;
            if (ReferenceEquals(code, _current))
            {
                Rotate();
            }

            return true;
        }
    }

    /// <summary>Normalises user input: upper-case, strips separators, maps Crockford aliases (O to 0, I and L to 1).</summary>
    /// <param name="input">User text.</param>
    /// <returns>10 characters, or null if the input is not a valid code.</returns>
    public static string? Normalize(string input)
    {
        var chars = new List<char>();
        foreach (var c0 in input)
        {
            if (c0 is '-' or ' ')
            {
                continue;
            }

            var c = char.ToUpperInvariant(c0);
            c = c switch { 'O' => '0', 'I' or 'L' => '1', _ => c };
            if (!PairingCode.Alphabet.Contains(c, StringComparison.Ordinal))
            {
                return null;
            }

            chars.Add(c);
        }

        return chars.Count == 10 ? new string(chars.ToArray()) : null;
    }

    private static string RandomChars(int n)
    {
        var bytes = RandomNumberGenerator.GetBytes(n);
        return new string(bytes.Select(b => PairingCode.Alphabet[b & 31]).ToArray());
    }

    private PairingCode Create() => new(RandomChars(4), RandomChars(6), _clock, _ttl, _max);
}
