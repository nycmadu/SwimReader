using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace SwimServer;

/// <summary>
/// The login that fronts the whole site: every page, API, socket and file needs a signed-in
/// account except the short public list in <see cref="IsPublic"/>. It runs in every mode and on
/// every hostname. It used to match one hostname and to be skipped in the local edition, and a
/// tunnel pointed at a local edition then published the site, its /setup form included.
///
/// <para>See docs/notes/accounts.md for the accounts themselves and how the first admin is made.</para>
/// </summary>
public sealed class AccessGate
{
    public const string CookieName = "swgate";
    public const string LoginPath = "/gate/login";
    public const string SetupPath = "/gate/setup";
    public const string AccountPath = "/account";
    const string AccountItem = "swim.account", SessionItem = "swim.session";

    readonly AccountStore _accounts;
    readonly SessionStore _sessions;
    readonly LoginThrottle _throttle = new();
    // A password check is deliberately slow. Two at a time bounds what a flood of them can take
    // from the feed threads, and with it the site-wide guessing rate.
    readonly SemaphoreSlim _checking = new(2);

    public AccessGate(AccountStore accounts, SessionStore sessions) { _accounts = accounts; _sessions = sessions; }

    /// <summary>Opens the stores in <paramref name="dir"/> and, when there is no account yet, makes
    /// the first admin from SWIM_ADMIN_USER / SWIM_ADMIN_PASS or the older SWIM_GATE_USER / _PASS.</summary>
    public static AccessGate Open(string dir)
    {
        var accounts = new AccountStore(Path.Combine(dir, "accounts.json"));
        if (accounts.NeedsFirstAdmin)
        {
            foreach (var prefix in new[] { "SWIM_ADMIN", "SWIM_GATE" })
            {
                var u = Environment.GetEnvironmentVariable(prefix + "_USER");
                var p = Environment.GetEnvironmentVariable(prefix + "_PASS");
                if (string.IsNullOrWhiteSpace(u) || string.IsNullOrWhiteSpace(p)) continue;
                var problem = accounts.CreateFirstAdmin(u, p, mustChange: AccountStore.PasswordProblem(p) is not null);
                Console.WriteLine(problem is null
                    ? $"[AUTH] Admin account '{u.Trim()}' created from {prefix}_USER / {prefix}_PASS"
                    : $"[AUTH] {prefix}_USER / {prefix}_PASS not used: {problem}");
                break;
            }
        }
        Console.WriteLine(accounts.NeedsFirstAdmin
            ? "[AUTH] No accounts yet: the site is locked. Open it at http://localhost on this machine to create the admin account."
            : $"[AUTH] Sign-in required ({accounts.All().Count} account(s))");
        return new AccessGate(accounts, new SessionStore(Path.Combine(dir, "sessions.json")));
    }

    /// <summary>The signed-in account behind a request, or null.</summary>
    public static Account? AccountOf(HttpContext ctx) => ctx.Items[AccountItem] as Account;

    // ── Rules ────────────────────────────────────────────────────────────────

    /// <summary>
    /// Paths that answer without a login. Exact paths only, plus the icon folder. A browser fetches
    /// the manifest and the service worker without credentials, so gated they would 401 and the site
    /// could never be installed. None carries any traffic data.
    /// </summary>
    public static bool IsPublic(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        return Is(path, LoginPath) || Is(path, SetupPath)
            || Is(path, "/manifest.webmanifest") || Is(path, "/sw.js")
            // What the login screen itself is drawn with.
            || Is(path, "/gate/gate.css") || Is(path, "/gate/gate.js")
            || Is(path, "/shared/gtk.js") || Is(path, "/shared/gtk-theme.css")
            || Is(path, "/offline.html") || Is(path, "/favicon.ico")
            || (path.StartsWith("/icons/", StringComparison.OrdinalIgnoreCase) && !path.Contains(".."));
    }

    /// <summary>The credential setup form can point the server at other feeds: admins only.</summary>
    public static bool IsAdminOnly(PathString path) =>
        path.StartsWithSegments("/setup") || path.StartsWithSegments("/api/setup");

    // The STARS service reads the first; the rest are the documented curl health checks.
    static readonly string[] LocalPaths =
        { "/api/enrich/aircraft", "/api/feed", "/api/feed/stdds", "/api/stats", "/api/system", "/api/storage" };

    /// <summary>A process on this machine reading one of a few endpoints it cannot sign in for.</summary>
    public static bool IsLocalService(HttpContext ctx) =>
        HttpMethods.IsGet(ctx.Request.Method)
        && LocalPaths.Any(p => Is(ctx.Request.Path.Value ?? "", p))
        && IsDirectLocal(ctx);

    /// <summary>
    /// Really this machine: loopback, no proxy header, and addressed as localhost. A tunnel also
    /// dials from loopback, so the address alone would let in the whole internet; the host name
    /// also stops a web page that points its own domain at 127.0.0.1.
    /// </summary>
    public static bool IsDirectLocal(HttpContext ctx) =>
        LaddService.IsLocalUnproxied(ctx)
        && (Is(ctx.Request.Host.Host, "localhost")
            || (IPAddress.TryParse(ctx.Request.Host.Host.Trim('[', ']'), out var ip) && IPAddress.IsLoopback(ip)));

    /// <summary>Did another site send this form? Fetch metadata when the browser gives it, because
    /// a tunnel may rewrite Host; otherwise Origin against Host.</summary>
    public static bool IsCrossSite(HttpRequest req)
    {
        if (HttpMethods.IsGet(req.Method) || HttpMethods.IsHead(req.Method) || HttpMethods.IsOptions(req.Method)) return false;
        var site = req.Headers["Sec-Fetch-Site"].ToString();
        if (site.Length > 0) return site is not ("same-origin" or "none");
        var origin = req.Headers.Origin.ToString();
        if (origin.Length == 0) return false;   // not a browser form
        return !Uri.TryCreate(origin, UriKind.Absolute, out var u) || !Is(u.Authority, req.Host.Value ?? "");
    }

    static bool WantsPage(HttpRequest req) =>
        HttpMethods.IsGet(req.Method)
        && (req.Headers["Sec-Fetch-Dest"].ToString() is "document" or "iframe"
            || req.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase));

    /// <summary>Only same-site relative paths may be a post-login destination. Browsers drop tabs
    /// and newlines from a URL, so a control character could turn "/x" into "//x".</summary>
    public static string SafeReturn(string? r) =>
        !string.IsNullOrEmpty(r) && r.StartsWith('/') && !r.StartsWith("//") && !r.Contains('\\') && !r.Any(char.IsControl)
            ? r : "/";

    /// <summary>Who is guessing. Cloudflare's header counts only on a connection from this machine,
    /// where the tunnel is; from anywhere else the caller could write it. IPv6 counts per /64.</summary>
    internal static string ClientKey(HttpContext ctx)
    {
        var ip = ctx.Connection.RemoteIpAddress;
        if (ip is not null && IPAddress.IsLoopback(ip)
            && IPAddress.TryParse(ctx.Request.Headers["CF-Connecting-IP"].ToString(), out var real)) ip = real;
        if (ip is null) return "?";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.AddressFamily == AddressFamily.InterNetworkV6
            ? Convert.ToHexString(ip.GetAddressBytes(), 0, 8) : ip.ToString();
    }

    static bool Is(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    // ── Pipeline ─────────────────────────────────────────────────────────────

    /// <summary>Call before anything that serves content: only what is registered after it is gated.</summary>
    public void Install(WebApplication app)
    {
        app.Use(Handle);
        MapSignIn(app);
        MapAccount(app);
    }

    async Task Handle(HttpContext ctx, Func<Task> next)
    {
        ctx.Response.Headers.XContentTypeOptions = "nosniff";
        ctx.Response.Headers.XFrameOptions = "SAMEORIGIN";
        ctx.Response.Headers["Referrer-Policy"] = "same-origin";

        if (IsCrossSite(ctx.Request)) { await Refuse(ctx, 403, "cross-site request refused"); return; }
        if (IsPublic(ctx.Request.Path.Value)) { await next(); return; }

        // Cloudflare caches by file extension and would hand its copy to anyone, signed in or not.
        ctx.Response.OnStarting(() =>
        {
            var cc = ctx.Response.Headers.CacheControl.ToString();
            if (!cc.Contains("no-store") && !cc.Contains("private"))
                ctx.Response.Headers.CacheControl =
                    cc.Length == 0 ? "private" : cc.Contains("public") ? cc.Replace("public", "private") : "private, " + cc;
            return Task.CompletedTask;
        });

        var session = _sessions.Find(ctx.Request.Cookies[CookieName]);
        var account = session is null ? null : _accounts.Find(session.User);
        if (session is null || account is null or { Disabled: true })
        {
            if (IsLocalService(ctx)) { await next(); return; }
            if (WantsPage(ctx.Request))
                // Drawn at the address that was asked for, so signing in is part of the page.
                await SignInScreen(ctx, SafeReturn(ctx.Request.Path + ctx.Request.QueryString), 401).ExecuteAsync(ctx);
            else
                await Refuse(ctx, 401, "sign in at " + LoginPath);
            return;
        }

        ctx.Items[AccountItem] = account;
        ctx.Items[SessionItem] = session;
        if (account.MustChange && !ctx.Request.Path.StartsWithSegments(AccountPath) && !Is(ctx.Request.Path.Value ?? "", "/api/logout"))
        {
            if (WantsPage(ctx.Request)) ctx.Response.Redirect(AccountPath);
            else await Refuse(ctx, 403, "choose a new password at " + AccountPath);
            return;
        }
        if (IsAdminOnly(ctx.Request.Path) && !account.IsAdmin) { await Refuse(ctx, 403, "admin only"); return; }

        await _sessions.Run(session, ctx, next);
    }

    static Task Refuse(HttpContext ctx, int status, string why)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.Headers.CacheControl = "no-store";
        return ctx.Response.WriteAsJsonAsync(new { error = why });
    }

    // ── Sign in, sign out, first admin ───────────────────────────────────────

    IResult SignInScreen(HttpContext ctx, string ret, int status) =>
        !_accounts.NeedsFirstAdmin ? AccountPages.Login(ctx, ret, null, status)
        : IsDirectLocal(ctx) ? Results.Redirect(SetupPath) : AccountPages.Locked(ctx);

    void MapSignIn(WebApplication app)
    {
        app.MapGet(LoginPath, (HttpContext ctx) => SignInScreen(ctx, SafeReturn(ctx.Request.Query["r"]), 200));

        app.MapPost(LoginPath, async (HttpContext ctx) =>
        {
            var form = await Form(ctx);
            var ret = SafeReturn(form["r"]);
            var (account, problem) = await Check(ctx, form["u"], form["p"]);
            if (account is null) return AccountPages.Login(ctx, ret, problem, 401);
            SignIn(ctx, account);
            return Results.Redirect(account.MustChange ? AccountPath : ret);
        }).DisableAntiforgery();

        // First run: whoever is at the machine names the admin. Never through a tunnel or the LAN.
        app.MapGet(SetupPath, (HttpContext ctx) =>
            _accounts.NeedsFirstAdmin && IsDirectLocal(ctx) ? AccountPages.Setup(ctx) : Results.Redirect(LoginPath));

        app.MapPost(SetupPath, async (HttpContext ctx) =>
        {
            if (!_accounts.NeedsFirstAdmin || !IsDirectLocal(ctx)) return Results.Redirect(LoginPath);
            var form = await Form(ctx);
            string? name = form["u"], pass = form["p"];
            var problem = pass != form["p2"] ? "The two passwords differ." : _accounts.CreateFirstAdmin(name, pass);
            if (problem is not null) return AccountPages.Setup(ctx, problem);
            var admin = _accounts.Find(name!.Trim())!;
            Console.WriteLine($"[AUTH] Admin account '{admin.Name}' created");
            SignIn(ctx, admin);
            return Results.Redirect("/");
        }).DisableAntiforgery();

        // The old operator sign-in. Admins are the operator now, so these only lead to the login.
        IResult Old(HttpContext ctx)
        {
            var ret = SafeReturn(ctx.Request.Query["r"]);
            return AccountOf(ctx) is { IsAdmin: true } ? Results.Redirect(ret)
                : Results.Redirect(LoginPath + "?r=" + Uri.EscapeDataString(ret));
        }
        app.MapGet("/login", Old);
        app.MapGet("/api/login", Old);

        app.MapGet("/api/me", (HttpContext ctx) =>
            AccountOf(ctx) is { } a ? Results.Json(new { user = a.Name, role = a.Role }) : Results.NotFound());

        app.MapPost("/api/logout", (HttpContext ctx) => { SignOut(ctx); return Results.Json(new { ok = true }); });
    }

    async Task<(Account?, string?)> Check(HttpContext ctx, string? name, string? pass)
    {
        const string busy = "Too many attempts. Try again in a few minutes.";
        var who = ClientKey(ctx);
        if (!_throttle.Allow(who)) return (null, busy);
        if (!await _checking.WaitAsync(TimeSpan.FromSeconds(10), ctx.RequestAborted)) return (null, busy);
        Account? a;
        try { a = _accounts.Verify(name?.Trim(), pass); }
        finally { _checking.Release(); }
        if (a is null)
        {
            Console.WriteLine($"[AUTH] Failed sign-in from {who}");   // not the name: people type passwords there
            return (null, "Wrong user name or password.");
        }
        _throttle.Reset(who);
        return (a, null);
    }

    void SignIn(HttpContext ctx, Account a)
    {
        _accounts.RecordLogin(a.Name);
        if (_sessions.Find(ctx.Request.Cookies[CookieName]) is { } old)
            _sessions.Revoke(s => s.TokenHash == old.TokenHash, ctx);
        ctx.Response.Cookies.Append(CookieName, _sessions.Create(a.Name), Cookie(ctx, httpOnly: true));
        // Not a credential: it only tells the pages to draw the operator parts (frame.js, home.css).
        if (a.IsAdmin) ctx.Response.Cookies.Append("sv", "1", Cookie(ctx, httpOnly: false));
        else ctx.Response.Cookies.Delete("sv");
        ctx.Response.Cookies.Delete("laddKey");   // the old operator cookie
    }

    void SignOut(HttpContext ctx)
    {
        if (ctx.Items[SessionItem] is Session s) _sessions.Revoke(x => x.TokenHash == s.TokenHash, ctx);
        foreach (var c in new[] { CookieName, "sv", "laddKey" }) ctx.Response.Cookies.Delete(c);
    }

    static CookieOptions Cookie(HttpContext ctx, bool httpOnly) => new()
    {
        HttpOnly = httpOnly,
        Secure = ctx.Request.IsHttps
            || Is(ctx.Request.Headers["X-Forwarded-Proto"].ToString(), "https")
            || ctx.Request.Headers["CF-Visitor"].ToString().Contains("https", StringComparison.OrdinalIgnoreCase),
        SameSite = SameSiteMode.Lax,
        MaxAge = SessionStore.Lifetime,
        Path = "/",
    };

    /// <summary>These forms are a few short fields, and two of them are open to strangers.</summary>
    static async Task<IFormCollection> Form(HttpContext ctx)
    {
        if (ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } f)
            f.MaxRequestBodySize = 16 * 1024;
        return ctx.Request.HasFormContentType ? await ctx.Request.ReadFormAsync() : FormCollection.Empty;
    }

    // ── /account ─────────────────────────────────────────────────────────────

    void MapAccount(WebApplication app)
    {
        IResult Page(HttpContext ctx, string? problem = null, string? done = null) =>
            AccountPages.Account(ctx, AccountOf(ctx)!, _accounts.All(), problem, done);

        app.MapGet(AccountPath, (HttpContext ctx) => Page(ctx));

        app.MapPost(AccountPath + "/logout", (HttpContext ctx) => { SignOut(ctx); return Results.Redirect(LoginPath); });

        app.MapPost(AccountPath + "/logout-others", (HttpContext ctx) =>
        {
            _sessions.RevokeUser(AccountOf(ctx)!.Name, ctx, ((Session)ctx.Items[SessionItem]!).TokenHash);
            return Page(ctx, done: "Every other device is signed out.");
        });

        app.MapPost(AccountPath + "/password", async (HttpContext ctx) =>
        {
            var form = await Form(ctx);
            var me = AccountOf(ctx)!;
            string? next = form["p"];
            if (next != form["p2"]) return Page(ctx, "The two new passwords differ.");
            if (next == form["old"]) return Page(ctx, "Choose a password you are not already using.");
            if (AccountStore.PasswordProblem(next) is { } weak) return Page(ctx, weak);
            var (ok, problem) = await Check(ctx, me.Name, form["old"]);
            if (ok is null) return Page(ctx, problem == "Wrong user name or password." ? "The current password is wrong." : problem);
            if (_accounts.SetPassword(me.Name, next!, mustChange: false) is { } bad) return Page(ctx, bad);
            _sessions.RevokeUser(me.Name, ctx, ((Session)ctx.Items[SessionItem]!).TokenHash);
            ctx.Items[AccountItem] = _accounts.Find(me.Name);
            return Page(ctx, done: "Password changed. Every other device is signed out.");
        }).DisableAntiforgery();

        app.MapPost(AccountPath + "/users/{action}", async (HttpContext ctx, string action) =>
        {
            var me = AccountOf(ctx)!;
            if (!me.IsAdmin || me.MustChange) return Results.Json(new { error = "admin only" }, statusCode: 403);
            var form = await Form(ctx);
            var name = form["name"].ToString().Trim();
            if (action != "add" && Is(name, me.Name)) return Page(ctx, "Another admin has to change your own account.");
            var temp = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
            var (problem, done) = action switch
            {
                "add" => (_accounts.Create(name, temp, form["role"].ToString(), mustChange: true), $"Added {name}. Temporary password: {temp}"),
                "reset" => (_accounts.SetPassword(name, temp, mustChange: true), $"New temporary password for {name}: {temp}"),
                "role" => (_accounts.SetRole(name, form["role"].ToString()), $"{name} is now {form["role"]}."),
                "disable" => (_accounts.SetDisabled(name, true), $"{name} can no longer sign in."),
                "enable" => (_accounts.SetDisabled(name, false), $"{name} can sign in again."),
                "delete" => (_accounts.Delete(name), $"Deleted {name}."),
                _ => ("Unknown action.", ""),
            };
            if (problem is not null) return Page(ctx, problem);
            // Role included: an open socket keeps the view it was opened with.
            if (action is not ("add" or "enable")) _sessions.RevokeUser(name, ctx);
            Console.WriteLine($"[AUTH] {me.Name}: {action} {name}");
            return Page(ctx, done: done);
        }).DisableAntiforgery();
    }
}
