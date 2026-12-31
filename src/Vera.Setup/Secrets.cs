using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Vera.Setup;

/// <summary>
/// API keys, tokens and passwords, kept out of the settings file.
/// Windows: each value is encrypted with DPAPI (machine scope for a machine-wide setup, so the scheduled task running as
/// SYSTEM can read it; user scope otherwise) and the file is limited to Administrators and SYSTEM, or to the user.
/// Linux: the file is mode 0600, readable only by its owner (root for a machine-wide setup).
/// An environment variable VERA_SECRET_&lt;NAME&gt; overrides a stored value, for containers and CI.
/// </summary>
public sealed class SecretStore
{
    public const string FileName = "secrets.json";
    private readonly string _path;
    private readonly bool _machine;
    private Dictionary<string, string> _items;

    public SecretStore(string configDir, bool machine)
    {
        _path = Path.Combine(configDir, FileName);
        _machine = machine;
        _items = File.Exists(_path) ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_path)) ?? new() : new();
    }

    /// <summary>The store that sits beside a settings file.</summary>
    public static SecretStore Beside(string settingsPath) =>
        new(Path.GetDirectoryName(Path.GetFullPath(settingsPath))!, Path.GetFullPath(settingsPath).StartsWith(SetupPaths.MachineDir, StringComparison.OrdinalIgnoreCase));

    public static string EnvName(string name) => "VERA_SECRET_" + new string(name.ToUpperInvariant().Select(c => char.IsAsciiLetterOrDigit(c) ? c : '_').ToArray());

    public IReadOnlyCollection<string> Names => _items.Keys;
    public bool Has(string name) => _items.ContainsKey(name) || Environment.GetEnvironmentVariable(EnvName(name)) is { Length: > 0 };

    public string? Get(string name)
    {
        if (Environment.GetEnvironmentVariable(EnvName(name)) is { Length: > 0 } env) return env;
        if (!_items.TryGetValue(name, out var stored)) return null;
        var bytes = Convert.FromBase64String(stored);
        return Encoding.UTF8.GetString(OperatingSystem.IsWindows() ? Dpapi.Unprotect(bytes) : bytes);
    }

    public void Set(string name, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        _items[name] = Convert.ToBase64String(OperatingSystem.IsWindows() ? Dpapi.Protect(bytes, _machine) : bytes);
    }

    public bool Remove(string name) => _items.Remove(name);

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var tmp = _path + ".tmp";
        WriteRestricted(tmp, JsonSerializer.Serialize(_items, new JsonSerializerOptions { WriteIndented = true }), _machine);
        File.Move(tmp, _path, overwrite: true);
    }

    /// <summary>Creates the file empty, restricts it, and only then writes: the content is never readable by others, not even briefly.</summary>
    public static void WriteRestricted(string file, string content, bool machine)
    {
        File.WriteAllText(file, "");
        Restrict(file, machine);
        File.WriteAllText(file, content);
    }

    /// <summary>
    /// A machine-wide data folder on Windows inherits ProgramData's defaults, which let every user read the scans and create
    /// files next to what the SYSTEM task uses. Limit it to Administrators and SYSTEM, and take ownership in case it existed.
    /// </summary>
    public static void RestrictFolder(string dir)
    {
        if (!OperatingSystem.IsWindows()) return;
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var sec = new DirectorySecurity();
        sec.SetOwner(admins);
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var who in new[] { admins, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
            sec.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(sec);
    }

    /// <summary>Owner-only on Linux; Administrators + SYSTEM (machine) or the current user + SYSTEM (user) on Windows.</summary>
    public static void Restrict(string file, bool machine)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            return;
        }
        var sec = new FileSecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var who = machine ? new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) : WindowsIdentity.GetCurrent().User!;
        sec.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(file).SetAccessControl(sec);
    }

    private static class Dpapi
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Blob { public int Size; public IntPtr Data; }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptProtectData(ref Blob input, string? description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr mem);

        private const int UiForbidden = 0x1, LocalMachine = 0x4;

        public static byte[] Protect(byte[] data, bool machine) => Run(data, (ref Blob i, out Blob o) => CryptProtectData(ref i, "VERA secret", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden | (machine ? LocalMachine : 0), out o));
        public static byte[] Unprotect(byte[] data) => Run(data, (ref Blob i, out Blob o) => CryptUnprotectData(ref i, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, out o));

        private delegate bool Call(ref Blob input, out Blob output);

        private static byte[] Run(byte[] data, Call call)
        {
            var h = GCHandle.Alloc(data, GCHandleType.Pinned);
            try
            {
                var input = new Blob { Size = data.Length, Data = h.AddrOfPinnedObject() };
                if (!call(ref input, out var output)) throw new InvalidOperationException($"Windows could not decrypt or encrypt a stored secret (error {Marshal.GetLastWin32Error()}). Enter it again in setup.");
                try
                {
                    var r = new byte[output.Size];
                    Marshal.Copy(output.Data, r, 0, output.Size);
                    return r;
                }
                finally { LocalFree(output.Data); }
            }
            finally { h.Free(); }
        }
    }
}
