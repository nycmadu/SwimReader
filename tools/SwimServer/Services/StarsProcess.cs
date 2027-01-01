using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace SwimServer;

/// <summary>
/// Runs the bundled SwimReader.Server (the STARS/DGScope feed on port 5000) as a child process,
/// so the desktop build is one thing to launch. The /dstars proxy in DgScopeRoutes reaches it at
/// <see cref="Address"/>. It lives in a stars/ folder beside the exe, which only the published package
/// has, so `dotnet run` and the Pi are unchanged. Its console output shares ours.
///
/// <para>Supervised: it is started again whenever it exits, and <see cref="Problem"/> says why it
/// is down. It used to be started once, so one crash, or a leftover copy still holding port 5000,
/// left STARS dead until the whole app was restarted, with nothing but "Unreachable" to go on.</para>
/// </summary>
static class StarsProcess
{
    const int UsualPort = 5000;
    static volatile int _port = UsualPort;

    /// <summary>Where the service answers, as host:port. The usual port unless another program on
    /// this machine holds it; on the Pi the service is its own unit and always on the usual one.</summary>
    public static string Address => $"127.0.0.1:{_port}";

    static readonly object Gate = new();
    static Process? _child;
    static bool _stopping;
    static volatile string? _lastError;

    /// <summary>Why the bundled service is not running, or null if it is (or is not ours to run).</summary>
    public static string? Problem { get; private set; }

    public static void Start(IHostApplicationLifetime lifetime)
    {
        if (Environment.GetEnvironmentVariable("SWIM_NO_STARS") is "1" or "true") return;
        var dir = Path.Combine(AppContext.BaseDirectory, "stars");
        var exe = Path.Combine(dir, OperatingSystem.IsWindows() ? "SwimReader.Server.exe" : "SwimReader.Server");
        if (!File.Exists(exe))
        {
            // Beside a wwwroot this is the published package, which should have it.
            if (Directory.Exists(Path.Combine(AppContext.BaseDirectory, "wwwroot")))
                Problem = $"{exe} is missing. Unzip the whole release, including the stars folder.";
            return;
        }

        lifetime.ApplicationStopping.Register(Stop);
        AppDomain.CurrentDomain.ProcessExit += (_, _) => Stop();
        _ = Task.Run(() => Supervise(exe, lifetime.ApplicationStopping));
    }

    static async Task Supervise(string exe, CancellationToken stop)
    {
        var wait = 0;
        while (!stop.IsCancellationRequested)
        {
            var ran = Stopwatch.StartNew();
            try
            {
                KillLeftovers(exe);
                // Not disposed: on shutdown this wait is canceled at the same moment Stop needs the
                // handle to end the child, and a disposed one would leave it running on the port.
                var p = Launch(exe);
                if (p is null) return;   // stopping
                await p.WaitForExitAsync(stop);
                Problem = Explain(_lastError) ?? $"It stopped (code {p.ExitCode}).";
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { Problem = "It could not be started: " + ex.Message; }

            wait = ran.Elapsed > TimeSpan.FromMinutes(5) ? 5 : Math.Min(wait + 5, 15);
            Console.Error.WriteLine($"[stars] SwimReader.Server is down. {Problem} Starting it again in {wait} s.");
            try { await Task.Delay(TimeSpan.FromSeconds(wait), stop); }
            catch (OperationCanceledException) { return; }
        }
    }

    static Process? Launch(string exe)
    {
        _port = PickPort(UsualPort, usualFailed: _lastError?.Contains("Failed to bind") == true);
        var url = "http://" + Address;
        if (_port != UsualPort) Console.WriteLine($"[stars] port {UsualPort} is in use by another program; using {_port}");
        var psi = new ProcessStartInfo(exe)
        {
            WorkingDirectory = Path.GetDirectoryName(exe)!,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        // Pin the port the proxy dials. Env is inherited, so the SCDSCONNECTION__* values that
        // Program.cs loaded from swimreader.config.json reach the child without a second copy.
        psi.Environment["ASPNETCORE_URLS"] = url;
        // Its appsettings.json names an endpoint on every interface, which beats ASPNETCORE_URLS
        // and would put the feed on the LAN with no login. Override that too.
        psi.Environment["Kestrel__Endpoints__Http__Url"] = url;

        lock (Gate)
        {
            if (_stopping) return null;
            _lastError = null;
            var p = new Process { StartInfo = psi };
            p.OutputDataReceived += (_, e) => Relay(e.Data, Console.Out);
            p.ErrorDataReceived += (_, e) => Relay(e.Data, Console.Error);
            p.Start();
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            _child = p;
            Problem = null;
            Console.WriteLine($"[stars] SwimReader.Server started (pid {p.Id}) on {url}");
            return p;
        }
    }

    /// <summary>The usual port if it can be bound, else one the system says is free.</summary>
    /// <param name="usualFailed">The service itself just failed to bind, whatever our own test says.</param>
    internal static int PickPort(int usual, bool usualFailed = false)
    {
        foreach (var port in usualFailed ? new[] { 0 } : new[] { usual, 0 })
        {
            var l = new TcpListener(IPAddress.Loopback, port);
            try { l.Start(); return ((IPEndPoint)l.LocalEndpoint).Port; }
            catch (SocketException) { /* taken, or reserved by Windows */ }
            finally { l.Stop(); }
        }
        return usual;
    }

    static void Relay(string? line, TextWriter to)
    {
        if (line is null) return;
        // The first exception line is the cause; what follows is its stack.
        if (_lastError is null && (line.Contains("Unhandled exception") || line.Contains("Failed to bind"))) _lastError = line.Trim();
        to.WriteLine(line);
    }

    internal static string? Explain(string? error) =>
        error is null ? null
        : error.Contains("Failed to bind") ? "Its port was taken by another program. Trying another port."
        : error;

    /// <summary>A copy of this same exe left behind when the app was killed. It would hold the
    /// port. Matched by full path, so another install's copy is never touched.</summary>
    static void KillLeftovers(string exe)
    {
        foreach (var p in Process.GetProcessesByName("SwimReader.Server"))
            using (p)
                try
                {
                    if (!string.Equals(p.MainModule?.FileName, exe, StringComparison.OrdinalIgnoreCase)) continue;
                    Console.WriteLine($"[stars] ending a leftover SwimReader.Server (pid {p.Id})");
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(5000);
                }
                catch (Exception ex) { Console.Error.WriteLine($"[stars] leftover pid {p.Id}: {ex.Message}"); }
    }

    static void Stop()
    {
        lock (Gate)
        {
            _stopping = true;
            try { if (_child is { HasExited: false } c) c.Kill(entireProcessTree: true); } catch { /* already gone */ }
        }
    }
}
