using System.Net;
using System.Text;

namespace SwimServer;

/// <summary>
/// The sign-in and account pages. Written here and not in wwwroot because wwwroot is behind the
/// login. Plain forms with no script, so the content policy can forbid scripts outright.
/// </summary>
static class AccountPages
{
    static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static IResult Login(HttpContext ctx, string ret, string? problem = null) => Page(ctx, "Sign in", $"""
        <form method="post" action="{AccessGate.LoginPath}">
          <input type="hidden" name="r" value="{E(ret)}">
          <label for="u">User name</label><input id="u" name="u" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
          <label for="p">Password</label><input id="p" name="p" type="password" autocomplete="current-password" required>
          {Note(problem, null)}
          <button type="submit">Sign in</button>
        </form>
        <p class="dim">Private site. Accounts are made by the administrator.</p>
        """, problem is null ? 200 : 401);

    public static IResult Setup(HttpContext ctx, string? problem = null) => Page(ctx, "Create the admin account", $"""
        <p class="dim">This is the first run. The admin can sign in from anywhere and add other people.</p>
        <form method="post" action="{AccessGate.SetupPath}">
          <label for="u">User name</label><input id="u" name="u" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
          {NewPassword()}
          {Note(problem, null)}
          <button type="submit">Create account</button>
        </form>
        """, problem is null ? 200 : 400);

    public static IResult Locked(HttpContext ctx) => Page(ctx, "Site locked", """
        <p>No account has been created yet.</p>
        <p class="dim">If this is your server, open the site on the server itself, at its localhost address, to create the admin account.</p>
        """, 503);

    public static IResult Account(HttpContext ctx, Account me, IReadOnlyList<Account> all, string? problem, string? done)
    {
        var b = new StringBuilder();
        b.Append($"""<p>Signed in as <b>{E(me.Name)}</b> ({E(me.Role)})</p>{Note(problem, done)}""");
        if (me.MustChange) b.Append("<p>Choose your own password to continue.</p>");
        b.Append($"""
            <h2>Change password</h2>
            <form method="post" action="/account/password">
              <input type="hidden" autocomplete="username" value="{E(me.Name)}">
              <label for="old">Current password</label><input id="old" name="old" type="password" autocomplete="current-password" required>
              {NewPassword()}
              <button type="submit">Change password</button>
            </form>
            """);
        if (me is { IsAdmin: true, MustChange: false }) b.Append(Users(me, all));
        b.Append("""
            <h2>Sign out</h2>
            <div class="row">
              <form method="post" action="/account/logout"><button class="small">Sign out</button></form>
              <form method="post" action="/account/logout-others"><button class="small">Sign out other devices</button></form>
            </div>
            """);
        if (!me.MustChange) b.Append("""<p><a href="/">Back to the site</a></p>""");
        return Page(ctx, "Account", b.ToString(), problem is null ? 200 : 400, wide: true);
    }

    static string Users(Account me, IReadOnlyList<Account> all)
    {
        var b = new StringBuilder("<h2>People</h2><div class=\"scroll\"><table><tr><th>User</th><th>Role</th><th>Last sign-in</th><th></th></tr>");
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
            </table></div>
            <h2>Add a person</h2>
            <form method="post" action="/account/users/add">
              <label for="name">User name</label><input id="name" name="name" autocomplete="off" autocapitalize="none" spellcheck="false" required>
              <label for="role">Role</label>
              <select id="role" name="role"><option value="{Roles.Member}">Member: every tool</option><option value="{Roles.Admin}">Admin: also people, setup and server status</option></select>
              <button type="submit">Add</button>
            </form>
            <p class="dim">You get a temporary password to pass on. It must be changed at the first sign-in.</p>
            """);
        return b.ToString();
    }

    static string Act(Account a, string action, string label, string? role = null) =>
        $"""<form method="post" action="/account/users/{action}"><input type="hidden" name="name" value="{E(a.Name)}">{(role is null ? "" : $"<input type=\"hidden\" name=\"role\" value=\"{role}\">")}<button class="small">{label}</button></form>""";

    static string NewPassword() => $"""
        <label for="p">New password (at least {AccountStore.MinPassword} characters)</label><input id="p" name="p" type="password" autocomplete="new-password" minlength="{AccountStore.MinPassword}" required>
        <label for="p2">New password again</label><input id="p2" name="p2" type="password" autocomplete="new-password" required>
        """;

    static string Note(string? problem, string? done) =>
        problem is not null ? $"<p class=\"err\" role=\"alert\">{E(problem)}</p>"
        : done is not null ? $"<p class=\"ok\" role=\"status\">{E(done)}</p>" : "";

    static IResult Page(HttpContext ctx, string title, string body, int status, bool wide = false)
    {
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.ContentSecurityPolicy =
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'self'; base-uri 'none'";
        return Results.Content($$"""
            <!doctype html><html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
            <meta name="theme-color" content="#0b0d10"><title>{{title}} - SwimReader</title>
            <link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/svg+xml" href="/icons/favicon.svg">
            <style>
              body{margin:0;background:#0b0d10;color:#ddd;font:16px system-ui,sans-serif;line-height:1.45}
              main{max-width:{{(wide ? 760 : 340)}}px;margin:0 auto;padding:{{(wide ? "32px" : "14vh")}} 20px 40px}
              h1{font-size:22px;color:#cccc44;margin:0 0 14px} h2{font-size:16px;color:#cccc44;margin:34px 0 4px}
              label{display:block;font-size:13px;color:#aaa;margin:14px 0 4px}
              input,select{width:100%;max-width:340px;box-sizing:border-box;padding:11px;font-size:16px;background:#15181d;color:#eee;border:1px solid #444;border-radius:6px}
              button{display:block;margin-top:20px;width:100%;max-width:340px;padding:12px;font-size:16px;background:#cccc44;color:#111;border:0;border-radius:6px;font-weight:600;cursor:pointer}
              button.small{margin:0;width:auto;padding:7px 10px;font-size:13px;background:#23272e;color:#ddd;border:1px solid #444;font-weight:400}
              :focus-visible{outline:2px solid #cccc44;outline-offset:2px} a{color:#cccc44}
              .row{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px} .scroll{overflow-x:auto}
              table{border-collapse:collapse;width:100%;font-size:14px} th,td{text-align:left;padding:8px 10px 8px 0;border-bottom:1px solid #2a2e35} td .row{margin:0}
              .dim{color:#999;font-size:13px} .err{color:#ff7b7b} .ok{color:#7ddc7d;overflow-wrap:anywhere}
            </style></head><body><main><h1>{{title}}</h1>{{body}}</main></body></html>
            """, "text/html; charset=utf-8", statusCode: status);
    }
}
