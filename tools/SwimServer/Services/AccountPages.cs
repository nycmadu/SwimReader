using System.Net;
using System.Text;

namespace SwimServer;

/// <summary>
/// The sign-in and account pages. Written here and not in wwwroot because wwwroot is behind the
/// login; their look is wwwroot/gate/, which is not. The login screen is the greeter of the home
/// page's desktop. Plain forms that work with scripts off, and a policy that allows no inline script.
/// </summary>
static class AccountPages
{
    static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static IResult Login(HttpContext ctx, string ret, string? problem, int status) => Greeter(ctx, "Welcome", $"""
        <form method="post" action="{AccessGate.LoginPath}">
          <input type="hidden" name="r" value="{E(ret)}">
          <div class="field"><label for="u">User name</label><input id="u" name="u" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus></div>
          <div class="field"><label for="p">Password</label><input id="p" name="p" type="password" autocomplete="current-password" required></div>
          {Note(problem, null)}
          <div class="lbtns"><button type="submit">Sign in</button></div>
        </form>
        <p class="dim">Private site. Accounts are made by the administrator.</p>
        """, status);

    public static IResult Setup(HttpContext ctx, string? problem = null) => Greeter(ctx, "Create the admin account", $"""
        <p class="dim">This is the first run. The admin can sign in from anywhere and add other people.</p>
        <form method="post" action="{AccessGate.SetupPath}">
          <div class="field"><label for="u">User name</label><input id="u" name="u" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus></div>
          {NewPassword()}
          {Note(problem, null)}
          <div class="lbtns"><button type="submit">Create account</button></div>
        </form>
        """, problem is null ? 200 : 400);

    public static IResult Locked(HttpContext ctx) => Greeter(ctx, "Site locked", """
        <p>No account has been created yet.</p>
        <p class="dim">If this is your server, open the site on the server itself, at its localhost address, to create the admin account.</p>
        """, 503);

    public static IResult Account(HttpContext ctx, Account me, IReadOnlyList<Account> all, string? problem, string? done)
    {
        var b = new StringBuilder();
        b.Append($"""<p>Signed in as <b>{E(me.Name)}</b> ({E(me.Role)})</p>{Note(problem, done)}""");
        if (me.MustChange) b.Append("<p>Choose your own password to continue.</p>");
        b.Append($"""
            <section><h2>Change password</h2>
            <form method="post" action="/account/password">
              <input type="hidden" autocomplete="username" value="{E(me.Name)}">
              <div class="field"><label for="old">Current password</label><input id="old" name="old" type="password" autocomplete="current-password" required></div>
              {NewPassword()}
              <button type="submit">Change password</button>
            </form></section>
            """);
        if (me is { IsAdmin: true, MustChange: false }) b.Append(Users(me, all));
        b.Append("""
            <section><h2>Sign out</h2>
            <div class="row">
              <form method="post" action="/account/logout" target="_top"><button>Sign out</button></form>
              <form method="post" action="/account/logout-others"><button>Sign out other devices</button></form>
            </div></section>
            """);
        if (!me.MustChange) b.Append("""<p><a href="/" target="_top">Back to the site</a></p>""");
        return Page(ctx, "Account", $"<main class=\"acct\"><h1>Account</h1>{b}</main>", problem is null ? 200 : 400);
    }

    static string Users(Account me, IReadOnlyList<Account> all)
    {
        var b = new StringBuilder("<section><h2>People</h2><div class=\"scroll\"><table><tr><th>User</th><th>Role</th><th>Last sign-in</th><th></th></tr>");
        foreach (var a in all.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase))
        {
            var state = a.Disabled ? " (disabled)" : a.MustChange ? " (temporary password)" : "";
            b.Append($"<tr><td>{E(a.Name)}<span class=\"dim\">{state}</span></td><td>{E(a.Role)}</td><td>{(a.LastLoginUtc is { } t ? t.ToString("yyyy-MM-dd HH:mm") + "Z" : "never")}</td><td><div class=\"row\">");
            if (!string.Equals(a.Name, me.Name, StringComparison.OrdinalIgnoreCase))
            {
                b.Append(Act(a, "reset", "Reset password"));
                b.Append(a.IsAdmin ? Act(a, "role", "Make member", Roles.Member) : Act(a, "role", "Make admin", Roles.Admin));
                b.Append(a.Disabled ? Act(a, "enable", "Enable") : Act(a, "disable", "Disable"));
                // Two steps with no script: only a disabled account offers Delete.
                if (a.Disabled) b.Append(Act(a, "delete", "Delete"));
            }
            b.Append("</div></td></tr>");
        }
        b.Append($"""
            </table></div></section>
            <section><h2>Add a person</h2>
            <form method="post" action="/account/users/add">
              <div class="field"><label for="name">User name</label><input id="name" name="name" autocomplete="off" autocapitalize="none" spellcheck="false" required></div>
              <div class="field"><label for="role">Role</label>
              <select id="role" name="role"><option value="{Roles.Member}">Member: every tool</option><option value="{Roles.Admin}">Admin: also people, setup and server status</option></select></div>
              <button type="submit">Add</button>
            </form>
            <p class="dim">You get a temporary password to pass on. It must be changed at the first sign-in.</p></section>
            """);
        return b.ToString();
    }

    static string Act(Account a, string action, string label, string? role = null) =>
        $"""<form method="post" action="/account/users/{action}"><input type="hidden" name="name" value="{E(a.Name)}">{(role is null ? "" : $"<input type=\"hidden\" name=\"role\" value=\"{role}\">")}<button>{label}</button></form>""";

    static string NewPassword() => $"""
        <div class="field"><label for="p">New password</label><input id="p" name="p" type="password" autocomplete="new-password" minlength="{AccountStore.MinPassword}" required></div>
        <div class="field"><label for="p2">Again</label><input id="p2" name="p2" type="password" autocomplete="new-password" required></div>
        <p class="dim">At least {AccountStore.MinPassword} characters.</p>
        """;

    static string Note(string? problem, string? done) =>
        problem is not null ? $"<p class=\"err\" role=\"alert\">{E(problem)}</p>"
        : done is not null ? $"<p class=\"ok\" role=\"status\">{E(done)}</p>" : "";

    static IResult Greeter(HttpContext ctx, string head, string body, int status) => Page(ctx, head, $"""
        <div class="greeter">
          <div class="lpanel"><b>SwimReader</b><span class="sub">System Wide Information Management</span><span class="pfill"></span><span class="pnfo">NOT FOR OPERATIONAL USE</span><span id="lclock"></span></div>
          <main class="lbox"><h1 class="lhead"><span class="face"></span>{head}</h1>{body}</main>
          <div class="lfoot">Parts of this program were built with AI-assisted development. Functionality may be incorrect.
            <div class="warn">NOT FOR OPERATIONAL USE. For situational awareness and reference only.</div></div>
        </div>
        """, status);

    static IResult Page(HttpContext ctx, string title, string body, int status)
    {
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.ContentSecurityPolicy =
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'self'; base-uri 'none'";
        return Results.Content($"""
            <!doctype html><html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
            <title>{title} - SwimReader</title>
            <link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/svg+xml" href="/icons/favicon.svg">
            <script src="/shared/gtk.js"></script>
            <link rel="stylesheet" href="/shared/gtk-theme.css"><link rel="stylesheet" href="/gate/gate.css">
            </head><body>{body}<script src="/gate/gate.js"></script></body></html>
            """, "text/html; charset=utf-8", statusCode: status);
    }
}
