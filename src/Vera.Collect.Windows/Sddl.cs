using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Vera.Core;

namespace Vera.Collect.Windows;

/// <summary>
/// Pure, cross-platform reader and writer for Windows security descriptors: SDDL text and the self-relative binary form
/// (as returned by GetNamedSecurityInfo or stored in a share's SHARE_INFO_502). .NET's own classes only run on Windows;
/// this one runs anywhere, so the Windows engine is tested on Linux CI too.
/// </summary>
public static class Sddl
{
    public sealed class Ace
    {
        public byte Type;          // 0 allow, 1 deny, 2 audit
        public byte Flags;         // OI 1, CI 2, NP 4, IO 8, ID 0x10, SA 0x40, FA 0x80
        public uint Mask;
        public string Sid = "";
    }

    public sealed class SecurityDescriptor
    {
        public string? Owner, Group;
        public ushort Control;
        public bool DaclPresent, SaclPresent;
        public List<Ace>? Dacl, Sacl;
        public bool Protected => (Control & 0x1000) != 0;
        public bool AutoInherited => (Control & 0x400) != 0;
    }

    private static readonly Dictionary<string, string> Alias = new()
    {
        ["WD"] = "S-1-1-0", ["CO"] = "S-1-3-0", ["CG"] = "S-1-3-1", ["OW"] = "S-1-3-4", ["NU"] = "S-1-5-2", ["IU"] = "S-1-5-4", ["SU"] = "S-1-5-6",
        ["AN"] = "S-1-5-7", ["ED"] = "S-1-5-9", ["PS"] = "S-1-5-10", ["AU"] = "S-1-5-11", ["RC"] = "S-1-5-12", ["SY"] = "S-1-5-18", ["LS"] = "S-1-5-19",
        ["NS"] = "S-1-5-20", ["BA"] = "S-1-5-32-544", ["BU"] = "S-1-5-32-545", ["BG"] = "S-1-5-32-546", ["PU"] = "S-1-5-32-547", ["AO"] = "S-1-5-32-548",
        ["SO"] = "S-1-5-32-549", ["PO"] = "S-1-5-32-550", ["BO"] = "S-1-5-32-551", ["RE"] = "S-1-5-32-552", ["RU"] = "S-1-5-32-554", ["RD"] = "S-1-5-32-555",
        ["NO"] = "S-1-5-32-556", ["MU"] = "S-1-5-32-558", ["LU"] = "S-1-5-32-559", ["IS"] = "S-1-5-32-568", ["ER"] = "S-1-5-32-573", ["AC"] = "S-1-15-2-1",
        ["ME"] = "S-1-16-8192", ["HI"] = "S-1-16-12288", ["SI"] = "S-1-16-16384", ["LW"] = "S-1-16-4096",
        ["TI"] = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    };
    private static readonly Dictionary<string, string> Reverse = Alias.GroupBy(kv => kv.Value).ToDictionary(g => g.Key, g => g.First().Key);

    private static readonly Dictionary<string, uint> Rights = new()
    {
        ["GA"] = 0x10000000, ["GX"] = 0x20000000, ["GW"] = 0x40000000, ["GR"] = 0x80000000,
        ["FA"] = 0x1F01FF, ["FR"] = 0x120089, ["FW"] = 0x120116, ["FX"] = 0x1200A0,
        ["SD"] = 0x10000, ["RC"] = 0x20000, ["WD"] = 0x40000, ["WO"] = 0x80000,
        ["CC"] = 0x1, ["DC"] = 0x2, ["LC"] = 0x4, ["SW"] = 0x8, ["RP"] = 0x10, ["WP"] = 0x20, ["DT"] = 0x40, ["LO"] = 0x80, ["CR"] = 0x100,
        ["KA"] = 0xF003F, ["KR"] = 0x20019, ["KW"] = 0x20006, ["KX"] = 0x20019
    };

    private static readonly (string code, byte bit)[] AceFlagCodes = { ("OI", 0x1), ("CI", 0x2), ("NP", 0x4), ("IO", 0x8), ("ID", 0x10), ("SA", 0x40), ("FA", 0x80) };

    public static string Sid(string token) => Alias.TryGetValue(token, out var s) ? s : token.StartsWith("S-", StringComparison.OrdinalIgnoreCase) ? token.ToUpperInvariant() : throw new FormatException($"Unknown SID alias {token}");

    // ───────────── SDDL text ─────────────
    public static SecurityDescriptor Parse(string sddl)
    {
        var sd = new SecurityDescriptor();
        var i = 0;
        while (i < sddl.Length)
        {
            if (char.IsWhiteSpace(sddl[i])) { i++; continue; }
            var tag = sddl[i]; i += 2;   // "O:" "G:" "D:" "S:"
            var end = NextSection(sddl, i);
            var body = sddl[i..end];
            switch (tag)
            {
                case 'O': sd.Owner = Sid(body); break;
                case 'G': sd.Group = Sid(body); break;
                case 'D': (sd.DaclPresent, sd.Dacl, sd.Control) = Acl(body, sd.Control, true); break;
                case 'S': (sd.SaclPresent, sd.Sacl, sd.Control) = Acl(body, sd.Control, false); break;
                default: throw new FormatException($"Unexpected '{tag}:' in SDDL");
            }
            i = end;
        }
        return sd;
    }

    private static int NextSection(string s, int from)
    {
        var depth = 0;
        for (var i = from; i < s.Length; i++)
        {
            if (s[i] == '(') depth++;
            else if (s[i] == ')') depth--;
            else if (depth == 0 && i > from && i + 1 < s.Length && s[i + 1] == ':' && s[i] is 'O' or 'G' or 'D' or 'S') return i;
        }
        return s.Length;
    }

    private static (bool present, List<Ace>? aces, ushort control) Acl(string body, ushort control, bool dacl)
    {
        var flagsEnd = body.IndexOf('(');
        var flags = flagsEnd < 0 ? body : body[..flagsEnd];
        if (flags.Contains("NO_ACCESS_CONTROL")) return (dacl ? false : false, null, (ushort)(control | (dacl ? 0x4 : 0x10)));
        if (flags.Contains('P')) control |= (ushort)(dacl ? 0x1000 : 0x2000);
        if (flags.Contains("AI")) control |= (ushort)(dacl ? 0x400 : 0x800);
        control |= (ushort)(dacl ? 0x4 : 0x10);
        var aces = new List<Ace>();
        var p = flagsEnd < 0 ? body.Length : flagsEnd;
        while (p < body.Length)
        {
            var close = body.IndexOf(')', p);
            var f = body[(p + 1)..close].Split(';');
            p = close + 1;
            var type = f[0] switch { "A" => (byte)0, "D" => (byte)1, "AU" => (byte)2, "AL" => (byte)3, _ => (byte)255 };
            if (type == 255) continue;   // object and callback ACEs are not used on files
            byte fl = 0;
            for (var k = 0; k + 1 < f[1].Length; k += 2)
                foreach (var (code, bit) in AceFlagCodes) if (f[1].Substring(k, 2) == code) fl |= bit;
            aces.Add(new Ace { Type = type, Flags = fl, Mask = Mask(f[2]), Sid = Sid(f[5]) });
        }
        return (true, aces, control);
    }

    private static uint Mask(string s)
    {
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return uint.Parse(s[2..], NumberStyles.HexNumber);
        if (s.Length > 0 && char.IsDigit(s[0])) return uint.Parse(s);
        uint m = 0;
        for (var i = 0; i + 1 < s.Length; i += 2)
            m |= Rights.TryGetValue(s.Substring(i, 2), out var r) ? r : throw new FormatException($"Unknown right {s.Substring(i, 2)}");
        return m;
    }

    public static string ToSddl(SecurityDescriptor sd)
    {
        static string S(string sid) => Reverse.TryGetValue(sid, out var a) ? a : sid;
        string Aces(List<Ace> list) => string.Concat(list.Select(a =>
            $"({a.Type switch { 0 => "A", 1 => "D", 2 => "AU", _ => "AL" }};{string.Concat(AceFlagCodes.Where(x => (a.Flags & x.bit) != 0).Select(x => x.code))};0x{a.Mask:x};;;{S(a.Sid)})"));
        var sb = new StringBuilder();
        if (sd.Owner is not null) sb.Append("O:").Append(S(sd.Owner));
        if (sd.Group is not null) sb.Append("G:").Append(S(sd.Group));
        sb.Append("D:");
        if (sd.Dacl is null) sb.Append("NO_ACCESS_CONTROL");
        else sb.Append((sd.Control & 0x1000) != 0 ? "P" : "").Append((sd.Control & 0x400) != 0 ? "AI" : "").Append(Aces(sd.Dacl));
        if (sd.Sacl is { Count: > 0 }) sb.Append("S:").Append((sd.Control & 0x800) != 0 ? "AI" : "").Append(Aces(sd.Sacl));
        return sb.ToString();
    }

    // ───────────── self-relative binary ─────────────
    public static SecurityDescriptor FromBinary(ReadOnlySpan<byte> b)
    {
        var sd = new SecurityDescriptor { Control = BinaryPrimitives.ReadUInt16LittleEndian(b[2..]) };
        int oOwner = BinaryPrimitives.ReadInt32LittleEndian(b[4..]), oGroup = BinaryPrimitives.ReadInt32LittleEndian(b[8..]),
            oSacl = BinaryPrimitives.ReadInt32LittleEndian(b[12..]), oDacl = BinaryPrimitives.ReadInt32LittleEndian(b[16..]);
        if (oOwner != 0) sd.Owner = ReadSid(b[oOwner..], out _);
        if (oGroup != 0) sd.Group = ReadSid(b[oGroup..], out _);
        sd.DaclPresent = (sd.Control & 0x4) != 0;
        sd.SaclPresent = (sd.Control & 0x10) != 0;
        if (sd.DaclPresent && oDacl != 0) sd.Dacl = ReadAcl(b[oDacl..]);
        if (sd.SaclPresent && oSacl != 0) sd.Sacl = ReadAcl(b[oSacl..]);
        return sd;
    }

    private static List<Ace> ReadAcl(ReadOnlySpan<byte> a)
    {
        var count = BinaryPrimitives.ReadUInt16LittleEndian(a[4..]);
        var list = new List<Ace>();
        var p = 8;
        for (var i = 0; i < count; i++)
        {
            var type = a[p]; var flags = a[p + 1]; var size = BinaryPrimitives.ReadUInt16LittleEndian(a[(p + 2)..]);
            if (type is 0 or 1 or 2 or 3)
                list.Add(new Ace { Type = type, Flags = flags, Mask = BinaryPrimitives.ReadUInt32LittleEndian(a[(p + 4)..]), Sid = ReadSid(a[(p + 8)..], out _) });
            p += size;
        }
        return list;
    }

    public static string ReadSid(ReadOnlySpan<byte> s, out int length)
    {
        var rev = s[0]; var n = s[1];
        ulong auth = 0;
        for (var i = 2; i < 8; i++) auth = (auth << 8) | s[i];
        var sb = new StringBuilder($"S-{rev}-{auth}");
        for (var i = 0; i < n; i++) sb.Append('-').Append(BinaryPrimitives.ReadUInt32LittleEndian(s[(8 + 4 * i)..]));
        length = 8 + 4 * n;
        return sb.ToString();
    }

    public static byte[] WriteSid(string sid)
    {
        var parts = sid.Split('-');
        var subs = parts.Skip(3).Select(uint.Parse).ToArray();
        var b = new byte[8 + 4 * subs.Length];
        b[0] = byte.Parse(parts[1]); b[1] = (byte)subs.Length;
        var auth = ulong.Parse(parts[2]);
        for (var i = 7; i >= 2; i--) { b[i] = (byte)(auth & 0xFF); auth >>= 8; }
        for (var i = 0; i < subs.Length; i++) BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8 + 4 * i), subs[i]);
        return b;
    }

    /// <summary>Self-relative binary form (used by tests to prove the binary reader).</summary>
    public static byte[] ToBinary(SecurityDescriptor sd)
    {
        byte[] AclBytes(List<Ace> aces)
        {
            var body = new List<byte>();
            foreach (var a in aces)
            {
                var sid = WriteSid(a.Sid);
                var size = (ushort)(8 + sid.Length);
                body.Add(a.Type); body.Add(a.Flags); body.AddRange(BitConverter.GetBytes(size)); body.AddRange(BitConverter.GetBytes(a.Mask)); body.AddRange(sid);
            }
            var h = new byte[8];
            h[0] = 2; BinaryPrimitives.WriteUInt16LittleEndian(h.AsSpan(2), (ushort)(8 + body.Count)); BinaryPrimitives.WriteUInt16LittleEndian(h.AsSpan(4), (ushort)aces.Count);
            return h.Concat(body).ToArray();
        }
        var outp = new List<byte>(new byte[20]);
        int Put(byte[]? x) { if (x is null) return 0; var o = outp.Count; outp.AddRange(x); return o; }
        var control = (ushort)(sd.Control | 0x8000);   // self-relative
        var oSacl = Put(sd.Sacl is { } s ? AclBytes(s) : null);
        var oDacl = Put(sd.Dacl is { } d ? AclBytes(d) : null);
        var oOwner = Put(sd.Owner is null ? null : WriteSid(sd.Owner));
        var oGroup = Put(sd.Group is null ? null : WriteSid(sd.Group));
        var b = outp.ToArray();
        b[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(2), control);
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(4), oOwner);
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(8), oGroup);
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(12), oSacl);
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(16), oDacl);
        return b;
    }
}
