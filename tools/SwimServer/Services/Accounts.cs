using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SwimServer;

public static class Roles
{
    public const string Admin = "admin";
    public const string Member = "member";
}

/// <summary>One person who may sign in. Immutable: every change replaces the record.</summary>
public sealed record Account(
    string Name, string Role, string Hash, bool MustChange, bool Disabled,
    DateTime CreatedUtc, DateTime? LastLoginUtc)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsAdmin => Role == Roles.Admin;
}

/// <summary>Salted PBKDF2-SHA256, stored as <c>pbkdf2-sha256$iterations$salt$hash</c>.</summary>
public static class PasswordHash
{
    const int Iterations = 600_000;

    public static string Create(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(Derive(password, salt, Iterations))}";
    }

    public static bool Verify(string password, string stored)
    {
        var p = stored.Split('$');
        if (p.Length != 4 || p[0] != "pbkdf2-sha256" || !int.TryParse(p[1], out var n) || n < 1) return false;
        try
        {
            return CryptographicOperations.FixedTimeEquals(
                Derive(password, Convert.FromBase64String(p[2]), n), Convert.FromBase64String(p[3]));
        }
        catch (FormatException) { return false; }
    }

    static byte[] Derive(string password, byte[] salt, int n) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, n, HashAlgorithmName.SHA256, 32);
}

/// <summary>
/// The accounts, in one JSON file (hashes only, never a password). Changes are saved before they
/// take effect, so what the site enforces is always what a restart would load.
///
/// <para>A file that exists but cannot be read leaves <see cref="Unreadable"/> set. That must not
/// look like "no accounts yet", or damaging the file would reopen first-run setup.</para>
/// </summary>
public sealed class AccountStore
{
    public const int MinPassword = 12;
    const int MaxPassword = 256;   // bounds the work one sign-in attempt can ask for
    static readonly Regex NameRule = new(@"\A[A-Za-z0-9._@-]{1,64}\z", RegexOptions.CultureInvariant);
    static readonly string DummyHash = PasswordHash.Create("no such account");

    readonly object _lock = new();
    readonly string _path;
    List<Account> _all = new();

    public bool Unreadable { get; }

    public AccountStore(string path)
    {
        _path = path;
        if (!File.Exists(path)) return;
        try
        {
            _all = JsonSerializer.Deserialize<List<Account>>(File.ReadAllText(path))
                   ?? throw new JsonException("empty file");
        }
        catch (Exception ex)
        {
            Unreadable = true;
            Console.Error.WriteLine($"[AUTH] cannot read {path}: {ex.Message}. Nobody can sign in until it is fixed.");
        }
    }

    public bool NeedsFirstAdmin { get { lock (_lock) return !Unreadable && _all.Count == 0; } }

    public IReadOnlyList<Account> All() { lock (_lock) return _all.ToArray(); }

    public Account? Find(string? name)
    {
        lock (_lock) return _all.Find(a => Same(a.Name, name));
    }

    /// <summary>The account these credentials open, or null. An unknown name costs the same hash
    /// as a wrong password, so the timing does not say which names exist.</summary>
    public Account? Verify(string? name, string? password)
    {
        if (password is null || password.Length > MaxPassword) return null;
        var a = Find(name);
        var ok = PasswordHash.Verify(password, a?.Hash ?? DummyHash);
        return ok && a is { Disabled: false } ? a : null;
    }

    public static string? PasswordProblem(string? password) =>
        password is null || password.Length < MinPassword ? $"Use at least {MinPassword} characters."
        : password.Length > MaxPassword ? $"Use at most {MaxPassword} characters."
        : null;

    /// <summary>Creates the first admin. Fails if any account exists, checked under the lock so two
    /// simultaneous setups cannot both succeed.</summary>
    public string? CreateFirstAdmin(string? name, string? password, bool mustChange = false) =>
        Create(name, password, Roles.Admin, mustChange, onlyIfEmpty: true);

    public string? Create(string? name, string? password, string role, bool mustChange, bool onlyIfEmpty = false)
    {
        name = name?.Trim();
        if (name is null || !NameRule.IsMatch(name)) return "A user name is 1 to 64 letters, digits, or . _ @ -";
        // A weak password is acceptable only as one that has to be replaced at the next sign-in.
        if (string.IsNullOrEmpty(password)) return "Enter a password.";
        if (!mustChange && PasswordProblem(password) is { } bad) return bad;
        if (role is not (Roles.Admin or Roles.Member)) return "Unknown role.";
        var made = new Account(name, role, PasswordHash.Create(password), mustChange, false, DateTime.UtcNow, null);
        return Change(all =>
        {
            if (onlyIfEmpty && all.Count > 0) return "An admin account already exists.";
            if (all.Exists(a => Same(a.Name, name))) return "That user name is taken.";
            all.Add(made);
            return null;
        });
    }

    public string? SetPassword(string name, string password, bool mustChange)
    {
        if (PasswordProblem(password) is { } bad) return bad;
        var hash = PasswordHash.Create(password);
        return Replace(name, a => a with { Hash = hash, MustChange = mustChange });
    }

    public string? SetRole(string name, string role) =>
        role is Roles.Admin or Roles.Member ? Replace(name, a => a with { Role = role }) : "Unknown role.";

    public string? SetDisabled(string name, bool disabled) => Replace(name, a => a with { Disabled = disabled });

    public string? RecordLogin(string name) => Replace(name, a => a with { LastLoginUtc = DateTime.UtcNow });

    public string? Delete(string name) =>
        Change(all => all.RemoveAll(a => Same(a.Name, name)) == 0 ? "No such user." : null);

    string? Replace(string name, Func<Account, Account> f) => Change(all =>
    {
        var i = all.FindIndex(a => Same(a.Name, name));
        if (i < 0) return "No such user.";
        all[i] = f(all[i]);
        return null;
    });

    string? Change(Func<List<Account>, string?> edit)
    {
        lock (_lock)
        {
            if (Unreadable) return "The accounts file cannot be read.";
            var next = new List<Account>(_all);
            if (edit(next) is { } problem) return problem;
            if (!next.Exists(a => a is { IsAdmin: true, Disabled: false })) return "There must be at least one active admin.";
            try { PrivateFile.Write(_path, JsonSerializer.Serialize(next, new JsonSerializerOptions { WriteIndented = true })); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[AUTH] cannot save {_path}: {ex.Message}");
                return "The change could not be saved on the server.";
            }
            _all = next;
            return null;
        }
    }

    static bool Same(string a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Replaces a file in one step, readable by the server's own user only (on Unix; on
/// Windows it inherits the folder's permissions).</summary>
static class PrivateFile
{
    public static void Write(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var tmp = path + ".tmp";
        File.Delete(tmp);
        var opt = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) opt.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var w = new StreamWriter(tmp, opt)) w.Write(text);
        File.Move(tmp, path, overwrite: true);
    }
}
