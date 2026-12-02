using System.Text;

namespace Jellyfin.Plugin.StatocystRelay.Http;

/// <summary>Raised for malformed or disallowed requests; carries the HTTP status to answer with.</summary>
public sealed class RelayHttpException : Exception
{
    public RelayHttpException(int status, string message)
        : base(message) => Status = status;

    public int Status { get; }
}

/// <summary>A parsed HTTP/1.x message head (request or response).</summary>
public sealed class HttpHead
{
    public string Start1 { get; init; } = string.Empty; // method | version
    public string Start2 { get; init; } = string.Empty; // target | status code
    public string Start3 { get; init; } = string.Empty; // version | reason

    public List<KeyValuePair<string, string>> Headers { get; } = new();

    public string Method => Start1;

    public string Target => Start2;

    public string Version => Start3;

    public int Status => int.TryParse(Start2, out var s) ? s : 0;

    public string? Get(string name)
    {
        string? v = null;
        foreach (var h in Headers)
        {
            if (h.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                v = v is null ? h.Value : v + ", " + h.Value;
            }
        }

        return v;
    }

    public bool HasToken(string header, string token)
    {
        var v = Get(header);
        return v is not null && v.Split(',').Any(t => t.Trim().Equals(token, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Content-Length, or null. Throws on conflicting or invalid values.</summary>
    public long? ContentLength()
    {
        long? result = null;
        foreach (var h in Headers)
        {
            if (!h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var part in h.Value.Split(','))
            {
                if (!long.TryParse(part.Trim(), System.Globalization.NumberStyles.None, null, out var n) || n < 0)
                {
                    throw new RelayHttpException(400, "invalid Content-Length");
                }

                if (result is not null && result != n)
                {
                    throw new RelayHttpException(400, "conflicting Content-Length");
                }

                result = n;
            }
        }

        return result;
    }

    public bool IsChunked()
    {
        var te = Get("Transfer-Encoding");
        if (te is null)
        {
            return false;
        }

        if (!te.Trim().Equals("chunked", StringComparison.OrdinalIgnoreCase))
        {
            throw new RelayHttpException(501, "unsupported Transfer-Encoding");
        }

        return true;
    }
}

/// <summary>Strict HTTP/1.x head parsing and request validation.</summary>
public static class HttpHeadParser
{
    public const int MaxHeadBytes = 16 * 1024;

    private static readonly HashSet<string> HopByHop = new(StringComparer.OrdinalIgnoreCase)
    {
        "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Upgrade",
    };

    private static readonly HashSet<string> ClientControlled = new(StringComparer.OrdinalIgnoreCase)
    {
        "X-Statocyst-Relay-Auth", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port", "Forwarded", "X-Real-IP",
    };

    /// <summary>Returns the index just past the CRLFCRLF terminator, or -1.</summary>
    public static int FindHeadEnd(ReadOnlySpan<byte> buf)
    {
        int i = buf.IndexOf("\r\n\r\n"u8);
        return i < 0 ? -1 : i + 4;
    }

    public static HttpHead ParseRequest(ReadOnlySpan<byte> head, string basePath = "/")
    {
        var h = Parse(head, request: true);
        if (h.Method.Equals("CONNECT", StringComparison.Ordinal))
        {
            throw new RelayHttpException(405, "CONNECT not allowed");
        }

        ValidateTarget(h.Target, basePath);
        if (h.Version is not ("HTTP/1.1" or "HTTP/1.0"))
        {
            throw new RelayHttpException(505, "unsupported HTTP version");
        }

        if (h.Version == "HTTP/1.1" && h.Get("Host") is null)
        {
            throw new RelayHttpException(400, "missing Host");
        }

        if (h.Get("Transfer-Encoding") is not null && h.Get("Content-Length") is not null)
        {
            throw new RelayHttpException(400, "Content-Length with Transfer-Encoding");
        }

        h.ContentLength();
        h.IsChunked();
        return h;
    }

    public static HttpHead ParseResponse(ReadOnlySpan<byte> head) => Parse(head, request: false);

    private static HttpHead Parse(ReadOnlySpan<byte> raw, bool request)
    {
        if (raw.Length > MaxHeadBytes)
        {
            throw new RelayHttpException(431, "head too large");
        }

        foreach (byte b in raw)
        {
            if (b == 0)
            {
                throw new RelayHttpException(400, "NUL in head");
            }
        }

        var text = Encoding.Latin1.GetString(raw);
        if (!text.EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            throw new RelayHttpException(400, "unterminated head");
        }

        var lines = text[..^4].Split("\r\n");
        foreach (var l in lines)
        {
            if (l.Contains('\r') || l.Contains('\n'))
            {
                throw new RelayHttpException(400, "bare CR/LF");
            }
        }

        var start = lines[0].Split(' ', 3);
        if (start.Length < 3 && !(start.Length == 2 && !request))
        {
            throw new RelayHttpException(400, "bad start line");
        }

        HttpHead head;
        if (request)
        {
            if (start[0].Length == 0 || !start[0].All(IsTokenChar) || start[1].Length == 0 || start[2].Contains(' '))
            {
                throw new RelayHttpException(400, "bad request line");
            }

            head = new HttpHead { Start1 = start[0], Start2 = start[1], Start3 = start[2] };
        }
        else
        {
            if (!start[0].StartsWith("HTTP/1.", StringComparison.Ordinal) || !int.TryParse(start[1], out _))
            {
                throw new RelayHttpException(502, "bad status line");
            }

            head = new HttpHead { Start1 = start[0], Start2 = start[1], Start3 = start.Length > 2 ? start[2] : string.Empty };
        }

        foreach (var line in lines.Skip(1))
        {
            if (line.Length == 0 || line[0] is ' ' or '\t')
            {
                throw new RelayHttpException(400, "obs-fold or empty header line");
            }

            int c = line.IndexOf(':');
            if (c <= 0)
            {
                throw new RelayHttpException(400, "bad header line");
            }

            var name = line[..c];
            if (!name.All(IsTokenChar))
            {
                throw new RelayHttpException(400, "bad header name");
            }

            head.Headers.Add(new(name, line[(c + 1)..].Trim(' ', '\t')));
        }

        return head;
    }

    /// <summary>Origin-form only, inside basePath, no dot segments.</summary>
    public static void ValidateTarget(string target, string basePath)
    {
        if (target.Length == 0 || target[0] != '/' || target.StartsWith("//", StringComparison.Ordinal))
        {
            throw new RelayHttpException(400, "only origin-form targets are allowed");
        }

        foreach (char ch in target)
        {
            if (ch < 0x21 || ch == 0x7f || ch == '\\' || ch > 0x7e)
            {
                throw new RelayHttpException(400, "illegal character in target");
            }
        }

        int q = target.IndexOfAny(new[] { '?', '#' });
        var path = q < 0 ? target : target[..q];
        string decoded;
        try
        {
            decoded = Uri.UnescapeDataString(path);
        }
        catch (UriFormatException)
        {
            throw new RelayHttpException(400, "bad percent-encoding");
        }

        if (decoded.Contains('\\') || decoded.Any(char.IsControl))
        {
            throw new RelayHttpException(400, "illegal character in path");
        }

        foreach (var seg in decoded.Split('/'))
        {
            if (seg is "." or "..")
            {
                throw new RelayHttpException(400, "dot segments not allowed");
            }
        }

        var bp = basePath.TrimEnd('/');
        if (bp.Length > 0 && decoded != bp && !decoded.StartsWith(bp + "/", StringComparison.Ordinal))
        {
            throw new RelayHttpException(403, "path outside base path");
        }
    }

    /// <summary>
    /// Serialises the upstream request: drops hop-by-hop headers (and those named by Connection) and any
    /// client-supplied forwarding headers, then adds ours.
    /// </summary>
    public static byte[] BuildUpstreamRequest(HttpHead h, string clientIp, string? hostForForwarded, bool keepUpgrade, string? secretHeader = null)
    {
        var drop = new HashSet<string>(HopByHop, StringComparer.OrdinalIgnoreCase);
        var conn = h.Get("Connection");
        if (conn is not null)
        {
            foreach (var t in conn.Split(','))
            {
                var tok = t.Trim();
                if (tok.Length > 0 && !tok.Equals("upgrade", StringComparison.OrdinalIgnoreCase) && !tok.Equals("close", StringComparison.OrdinalIgnoreCase) && !tok.Equals("keep-alive", StringComparison.OrdinalIgnoreCase))
                {
                    drop.Add(tok);
                }
            }
        }

        var sb = new StringBuilder();
        sb.Append(h.Method).Append(' ').Append(h.Target).Append(" HTTP/1.1\r\n");
        foreach (var kv in h.Headers)
        {
            if (drop.Contains(kv.Key) || ClientControlled.Contains(kv.Key))
            {
                continue;
            }

            sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
        }

        if (keepUpgrade)
        {
            sb.Append("Connection: Upgrade\r\nUpgrade: ").Append(h.Get("Upgrade")).Append("\r\n");
        }
        else
        {
            sb.Append("Connection: close\r\n"); // one upstream connection per request: simple, loopback-cheap
        }

        sb.Append("X-Forwarded-For: ").Append(clientIp).Append("\r\n");
        sb.Append("X-Forwarded-Proto: https\r\n");
        if (secretHeader is not null)
        {
            sb.Append("X-Statocyst-Relay-Auth: ").Append(secretHeader).Append("\r\n");
        }

        if (hostForForwarded is not null)
        {
            sb.Append("X-Forwarded-Host: ").Append(hostForForwarded).Append("\r\n");
        }

        sb.Append("\r\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    /// <summary>Re-serialises a final response head without hop-by-hop headers (we always ask upstream for close).</summary>
    public static byte[] BuildClientResponse(HttpHead r)
    {
        var sb = new StringBuilder();
        sb.Append(r.Start1).Append(' ').Append(r.Start2).Append(' ').Append(r.Start3).Append("\r\n");
        foreach (var kv in r.Headers)
        {
            if (kv.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase) || kv.Key.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
        }

        sb.Append("\r\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    private static bool IsTokenChar(char c) =>
        c is > ' ' and < (char)0x7f && "()<>@,;:\\\"/[]?={} \t".IndexOf(c) < 0;
}
