using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SwimServer;

public sealed record Session(string TokenHash, string User, DateTime ExpiresUtc);

/// <summary>
/// Signed-in browsers. The cookie holds a random token and the server keeps only its SHA-256, so
/// the file cannot be used to sign in. Kept on disk so a deploy does not sign everyone out.
///
/// <para>Revoking also aborts that session's open requests. Every scope here is one long-lived
/// WebSocket, authorized once when it opened, so without that a removed user would keep receiving
/// live traffic for as long as they left the tab open.</para>
/// </summary>
public sealed class SessionStore
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);

    readonly object _lock = new();
    readonly string _path;
    readonly ConcurrentDictionary<string, Session> _all = new(StringComparer.Ordinal);
    readonly ConcurrentDictionary<HttpContext, string> _open = new();

    public SessionStore(string path)
    {
        _path = path;
        if (!File.Exists(path)) return;
        try
        {
            foreach (var s in JsonSerializer.Deserialize<List<Session>>(File.ReadAllText(path)) ?? new())
                if (s.ExpiresUtc > DateTime.UtcNow) _all[s.TokenHash] = s;
        }
        catch (Exception ex) { Console.Error.WriteLine($"[AUTH] cannot read {path}, everyone must sign in again: {ex.Message}"); }
    }

    /// <summary>Returns the token for the cookie; it is not recoverable afterward.</summary>
    public string Create(string user)
    {
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var s = new Session(HashOf(token), user, DateTime.UtcNow + Lifetime);
        _all[s.TokenHash] = s;
        Revoke(x => x.ExpiresUtc <= DateTime.UtcNow);
        return token;
    }

    public Session? Find(string? token) =>
        !string.IsNullOrEmpty(token) && token.Length <= 128
        && _all.TryGetValue(HashOf(token), out var s) && s.ExpiresUtc > DateTime.UtcNow ? s : null;

    /// <summary>Runs a request as part of its session, so revoking the session ends it.</summary>
    public async Task Run(Session s, HttpContext ctx, Func<Task> next)
    {
        _open[ctx] = s.TokenHash;
        try
        {
            // Revoked between Find and here: the abort below would have missed this request.
            if (!_all.ContainsKey(s.TokenHash)) { ctx.Abort(); return; }
            await next();
        }
        finally { _open.TryRemove(ctx, out _); }
    }

    /// <param name="current">The request asking, which is left to finish its response.</param>
    public void Revoke(Func<Session, bool> which, HttpContext? current = null)
    {
        foreach (var s in _all.Values.Where(which).ToArray()) _all.TryRemove(s.TokenHash, out _);
        foreach (var (ctx, hash) in _open)
            if (ctx != current && !_all.ContainsKey(hash)) ctx.Abort();
        Save();
    }

    public void RevokeUser(string user, HttpContext? current = null, string? keep = null) =>
        Revoke(s => string.Equals(s.User, user, StringComparison.OrdinalIgnoreCase) && s.TokenHash != keep, current);

    void Save()
    {
        lock (_lock)
        {
            try { PrivateFile.Write(_path, JsonSerializer.Serialize(_all.Values.ToArray())); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            { Console.Error.WriteLine($"[AUTH] cannot save {_path}: {ex.Message}"); }
        }
    }

    static string HashOf(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}

/// <summary>
/// Slows password guessing: ten tries per address in fifteen minutes. Per address and not per
/// account, because locking an account would let any stranger lock the owner out.
/// </summary>
public sealed class LoginThrottle(Func<DateTime>? clock = null)
{
    public const int Tries = 10;
    static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    readonly Func<DateTime> _now = clock ?? (() => DateTime.UtcNow);
    readonly Dictionary<string, (int Count, DateTime Start)> _seen = new();

    /// <summary>Counts the attempt before it is checked, so a burst in parallel cannot slip past.</summary>
    public bool Allow(string who)
    {
        lock (_seen)
        {
            var now = _now();
            if (_seen.Count > 5000)
                foreach (var k in _seen.Where(e => now - e.Value.Start >= Window).Select(e => e.Key).ToArray()) _seen.Remove(k);
            if (!_seen.TryGetValue(who, out var e) || now - e.Start >= Window) e = (0, now);
            _seen[who] = (e.Count + 1, e.Start);
            return e.Count < Tries;
        }
    }

    public void Reset(string who) { lock (_seen) _seen.Remove(who); }
}
