using System.Net;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using SwimServer;
using Xunit;

/// <summary>The gate's rules, each of which fails open or shut silently when wrong.</summary>
public class AccessGateTests
{
    [Theory]
    [InlineData("/manifest.webmanifest", true)]
    [InlineData("/sw.js", true)]
    [InlineData("/offline.html", true)]
    [InlineData("/icons/icon-192.png", true)]
    [InlineData("/gate/login", true)]
    [InlineData("/gate/setup", true)]
    [InlineData("/", false)]
    [InlineData("/api/stats", false)]
    [InlineData("/account", false)]
    [InlineData("/setup", false)]
    [InlineData("/gate/gate.css", true)]
    [InlineData("/shared/gtk.js", true)]
    [InlineData("/shared/gtk.css", false)]
    [InlineData("/gate/login/x", false)]
    [InlineData("/sw.js.map", false)]
    [InlineData("/icons/../api/stats", false)]
    [InlineData("/icons/..\\api\\stats", false)]
    [InlineData("/api/icons/x", false)]
    [InlineData("/shared/pwa.js", false)]
    [InlineData(null, false)]
    public void PublicPaths_AreExact(string? path, bool expected) =>
        Assert.Equal(expected, AccessGate.IsPublic(path));

    [Theory]
    [InlineData("/track/AAL1?x=1", "/track/AAL1?x=1")]
    [InlineData("//evil.example", "/")]
    [InlineData("/\\evil.example", "/")]
    [InlineData("/\t/evil.example", "/")]
    [InlineData("https://evil.example/", "/")]
    [InlineData("", "/")]
    [InlineData(null, "/")]
    public void ReturnPath_StaysOnSite(string? r, string expected) =>
        Assert.Equal(expected, AccessGate.SafeReturn(r));

    static HttpContext Ctx(string ip, string host, params string[] headers)
    {
        var c = new DefaultHttpContext();
        c.Request.Method = "GET";
        c.Connection.RemoteIpAddress = IPAddress.Parse(ip);
        c.Request.Host = new HostString(host);
        for (var i = 0; i + 1 < headers.Length; i += 2) c.Request.Headers[headers[i]] = headers[i + 1];
        return c;
    }

    /// <summary>A tunnel dials from loopback, so this is what keeps first-run setup off the internet.</summary>
    [Fact]
    public void DirectLocal_IsOnlyThisMachine()
    {
        Assert.True(AccessGate.IsDirectLocal(Ctx("127.0.0.1", "localhost:5001")));
        Assert.True(AccessGate.IsDirectLocal(Ctx("::1", "[::1]:5001")));
        Assert.False(AccessGate.IsDirectLocal(Ctx("127.0.0.1", "swim.example.org")));
        Assert.False(AccessGate.IsDirectLocal(Ctx("127.0.0.1", "localhost", "CF-Connecting-IP", "203.0.113.9")));
        Assert.False(AccessGate.IsDirectLocal(Ctx("192.168.1.9", "localhost:5001")));
    }

    [Fact]
    public void ThrottleKey_TrustsCloudflareOnlyFromTheTunnel()
    {
        Assert.Equal("203.0.113.9", AccessGate.ClientKey(Ctx("127.0.0.1", "h", "CF-Connecting-IP", "203.0.113.9")));
        Assert.Equal("192.168.1.9", AccessGate.ClientKey(Ctx("192.168.1.9", "h", "CF-Connecting-IP", "203.0.113.9")));
        Assert.Equal(AccessGate.ClientKey(Ctx("2001:db8::1", "h")), AccessGate.ClientKey(Ctx("2001:db8::2", "h")));
    }

    [Theory]
    [InlineData("Sec-Fetch-Site", "cross-site", true)]
    [InlineData("Sec-Fetch-Site", "same-site", true)]
    [InlineData("Sec-Fetch-Site", "same-origin", false)]
    [InlineData("Origin", "https://evil.example", true)]
    [InlineData("Origin", "null", true)]
    [InlineData("Origin", "https://swim.example.org", false)]
    [InlineData("X-None", "1", false)]
    public void CrossSiteForms_AreRecognized(string header, string value, bool cross)
    {
        var c = Ctx("127.0.0.1", "swim.example.org", header, value);
        c.Request.Method = "POST";
        Assert.Equal(cross, AccessGate.IsCrossSite(c.Request));
    }

    [Fact]
    public void Throttle_StopsAfterTheLimit_AndReopens()
    {
        var now = new DateTime(2026, 1, 1);
        var t = new LoginThrottle(() => now);
        for (var i = 0; i < LoginThrottle.Tries; i++) Assert.True(t.Allow("a"));
        Assert.False(t.Allow("a"));
        Assert.True(t.Allow("b"));
        now = now.AddMinutes(15);
        Assert.True(t.Allow("a"));
    }
}

public sealed class AccountStoreTests : IDisposable
{
    readonly string _dir = Directory.CreateTempSubdirectory("swimacct").FullName;
    string File_ => Path.Combine(_dir, "accounts.json");
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void AccountsSurviveARestart_WithoutThePassword()
    {
        var s = new AccountStore(File_);
        Assert.True(s.NeedsFirstAdmin);
        Assert.Null(s.CreateFirstAdmin("Chris", "correct horse battery"));
        Assert.NotNull(s.CreateFirstAdmin("second", "correct horse battery"));
        Assert.DoesNotContain("correct horse", File.ReadAllText(File_));
        var again = new AccountStore(File_);
        Assert.False(again.NeedsFirstAdmin);
        Assert.True(again.Verify("chris", "correct horse battery")!.IsAdmin);
        Assert.Null(again.Verify("chris", "Correct horse battery"));
        Assert.Null(again.Verify("nobody", "correct horse battery"));
    }

    [Fact]
    public void TheLastAdminCannotBeRemoved()
    {
        var s = new AccountStore(File_);
        s.CreateFirstAdmin("a", "correct horse battery");
        Assert.NotNull(s.Delete("a"));
        Assert.NotNull(s.SetDisabled("a", true));
        Assert.NotNull(s.SetRole("a", Roles.Member));
        Assert.True(s.Find("a") is { IsAdmin: true, Disabled: false });
    }

    /// <summary>Otherwise damaging the file would hand the site to whoever is at the console next.</summary>
    [Fact]
    public void ADamagedFileDoesNotReopenSetup()
    {
        File.WriteAllText(File_, "{ nope");
        var s = new AccountStore(File_);
        Assert.False(s.NeedsFirstAdmin);
        Assert.NotNull(s.CreateFirstAdmin("a", "correct horse battery"));
        Assert.Equal("{ nope", File.ReadAllText(File_));
    }

    [Fact]
    public void SessionsAreStoredHashed_AndRevocable()
    {
        var path = Path.Combine(_dir, "sessions.json");
        var s = new SessionStore(path);
        var token = s.Create("a");
        Assert.DoesNotContain(token, File.ReadAllText(path));
        Assert.Equal("a", new SessionStore(path).Find(token)!.User);
        s.RevokeUser("A");
        Assert.Null(s.Find(token));
        Assert.Null(new SessionStore(path).Find(token));
    }
}

/// <summary>The gate in a real pipeline, over real sockets.</summary>
public sealed class AccessGatePipelineTests : IAsyncLifetime
{
    const string Pass = "correct horse battery";
    readonly string _dir = Directory.CreateTempSubdirectory("swimgate").FullName;
    readonly TaskCompletionSource _socketEnded = new(TaskCreationOptions.RunContinuationsAsynchronously);
    AccountStore _accounts = null!;
    WebApplication _app = null!;
    string _url = "";

    public async Task InitializeAsync()
    {
        var b = WebApplication.CreateBuilder();
        b.Logging.ClearProviders();
        b.WebHost.UseUrls("http://127.0.0.1:0");
        _app = b.Build();
        _accounts = new AccountStore(Path.Combine(_dir, "accounts.json"));
        new AccessGate(_accounts, new SessionStore(Path.Combine(_dir, "sessions.json"))).Install(_app);
        _app.UseWebSockets();
        _app.MapGet("/", () => "home");
        _app.MapGet("/api/stats", () => "stats");
        _app.MapGet("/api/secret", (HttpContext c) => { c.Response.Headers.CacheControl = "public, max-age=9"; return "secret"; });
        _app.MapGet("/api/setup", () => "creds");
        _app.MapGet("/api/op", (HttpContext c) => LaddService.OperatorView(c, null).ToString());
        _app.MapGet("/ws", async (HttpContext c) =>
        {
            using var ws = await c.WebSockets.AcceptWebSocketAsync();
            try { await ws.ReceiveAsync(new byte[8], c.RequestAborted); } catch { /* ended */ }
            _socketEnded.TrySetResult();
        });
        await _app.StartAsync();
        _url = _app.Urls.First();
    }

    public async Task DisposeAsync() { await _app.DisposeAsync(); Directory.Delete(_dir, true); }

    HttpClient Browser(bool tunneled = true)
    {
        var c = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false }) { BaseAddress = new Uri(_url) };
        if (tunneled) c.DefaultRequestHeaders.Add("CF-Connecting-IP", "203.0.113.9");
        return c;
    }

    static Task<HttpResponseMessage> Post(HttpClient c, string path, params string[] kv) =>
        c.PostAsync(path, new FormUrlEncodedContent(kv.Chunk(2).Select(p => KeyValuePair.Create(p[0], p[1]))));

    async Task<HttpClient> SignedIn(string user, string pass = Pass)
    {
        var c = Browser();
        var r = await Post(c, "/gate/login", "u", user, "p", pass);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        return c;
    }

    [Fact]
    public async Task StrangersGetNothing()
    {
        _accounts.CreateFirstAdmin("chris", Pass);
        using var c = Browser();
        foreach (var p in new[] { "/", "/api/stats", "/api/secret", "/api/setup", "/account", "/ws", "/nothing", "/API/SECRET", "//api/secret" })
        {
            var r = await c.GetAsync(_url + p);
            Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        }
        c.DefaultRequestHeaders.Add("Accept", "text/html");
        var page = await c.GetAsync("/tsd?x=1");
        Assert.Equal(HttpStatusCode.Unauthorized, page.StatusCode);
        Assert.Contains("name=\"r\" value=\"/tsd?x=1\"", await page.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, (await Post(c, "/gate/login", "u", "chris", "p", "wrong password")).StatusCode);
    }

    [Fact]
    public async Task FirstAdminIsMadeOnTheMachineOnly()
    {
        using var remote = Browser();
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await remote.GetAsync("/gate/login")).StatusCode);
        await Post(remote, "/gate/setup", "u", "evil", "p", Pass, "p2", Pass);
        Assert.True(_accounts.NeedsFirstAdmin);

        using var local = Browser(tunneled: false);
        await Post(local, "/gate/setup", "u", "chris", "p", Pass, "p2", Pass);
        Assert.Equal("secret", await local.GetStringAsync("/api/secret"));
        using var second = Browser(tunneled: false);
        await Post(second, "/gate/setup", "u", "evil", "p", Pass, "p2", Pass);
        Assert.Null(_accounts.Find("evil"));
    }

    [Fact]
    public async Task RolesDecide_AndNothingIsPubliclyCacheable()
    {
        _accounts.CreateFirstAdmin("chris", Pass);
        _accounts.Create("bob", Pass, Roles.Member, mustChange: false);
        using var admin = await SignedIn("chris");
        using var bob = await SignedIn("bob");
        var r = await bob.GetAsync("/api/secret");
        Assert.True(r.Headers.CacheControl!.Private);
        Assert.False(r.Headers.CacheControl.Public);
        Assert.Equal("True", await admin.GetStringAsync("/api/op"));
        Assert.Equal("False", await bob.GetStringAsync("/api/op"));
        Assert.Equal("creds", await admin.GetStringAsync("/api/setup"));
        Assert.Equal(HttpStatusCode.Forbidden, (await bob.GetAsync("/api/setup")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Post(bob, "/account/users/role", "name", "bob", "role", "admin")).StatusCode);
        Assert.DoesNotContain("Add a person", await bob.GetStringAsync("/account"));
    }

    [Fact]
    public async Task ATemporaryPasswordOpensOnlyTheAccountPage()
    {
        _accounts.CreateFirstAdmin("chris", Pass);
        using var admin = await SignedIn("chris");
        var html = await (await Post(admin, "/account/users/add", "name", "bob", "role", "member")).Content.ReadAsStringAsync();
        var temp = System.Text.RegularExpressions.Regex.Match(html, "Temporary password: ([0-9a-f]{16})").Groups[1].Value;
        using var bob = await SignedIn("bob", temp);
        Assert.Equal(HttpStatusCode.Forbidden, (await bob.GetAsync("/api/secret")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Post(bob, "/account/password", "old", temp, "p", Pass, "p2", Pass)).StatusCode);
        Assert.Equal("secret", await bob.GetStringAsync("/api/secret"));
    }

    [Fact]
    public async Task DisablingSomeoneEndsTheirOpenSocket()
    {
        _accounts.CreateFirstAdmin("chris", Pass);
        _accounts.Create("bob", Pass, Roles.Member, mustChange: false);
        using var admin = await SignedIn("chris");
        using var ws = new ClientWebSocket();
        ws.Options.Proxy = null;
        var login = await Post(Browser(), "/gate/login", "u", "bob", "p", Pass);
        ws.Options.SetRequestHeader("Cookie", login.Headers.GetValues("Set-Cookie").First(x => x.StartsWith("swgate=")).Split(';')[0]);
        await ws.ConnectAsync(new Uri(_url.Replace("http", "ws") + "/ws"), default);
        await Post(admin, "/account/users/disable", "name", "bob");
        await _socketEnded.Task.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task SigningOutKillsTheCookieItself()
    {
        _accounts.CreateFirstAdmin("chris", Pass);
        var login = await Post(Browser(), "/gate/login", "u", "chris", "p", Pass);
        var cookie = login.Headers.GetValues("Set-Cookie").First(x => x.StartsWith("swgate=")).Split(';')[0];
        using var c = new HttpClient(new HttpClientHandler { UseCookies = false, UseProxy = false }) { BaseAddress = new Uri(_url) };
        c.DefaultRequestHeaders.Add("Cookie", cookie);
        Assert.Equal("secret", await c.GetStringAsync("/api/secret"));
        await c.PostAsync("/api/logout", null);
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync("/api/secret")).StatusCode);
    }
}

public class StarsProcessTests
{
    [Fact]
    public void ABusyPortIsSteppedAround()
    {
        var other = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        other.Start();
        var taken = ((IPEndPoint)other.LocalEndpoint).Port;
        Assert.NotEqual(taken, StarsProcess.PickPort(taken));
        other.Stop();
        Assert.Equal(taken, StarsProcess.PickPort(taken));
        Assert.NotEqual(taken, StarsProcess.PickPort(taken, usualFailed: true));
    }
}
