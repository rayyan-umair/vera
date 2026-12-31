using Vera.Core;

namespace Vera.Engine.Access;

public sealed class PrincipalAccess
{
    public string PrincipalId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Kind { get; set; } = "account";
    public List<Right> Rights { get; set; } = new();
    public string How { get; set; } = "";
    public List<string> Chain { get; set; } = new();
}

/// <summary>Dispatches to the right engine, caches per scan, and answers the object view ("who can get in here, and how").</summary>
public sealed class AccessService
{
    private readonly ScanData _d;
    private readonly Dictionary<(string, string, bool), AccessResult> _cache = new();

    public AccessService(ScanData d) => _d = d;

    public AccessResult Evaluate(string accountId, string path, bool network = false)
    {
        var key = (accountId, path, network);
        if (_cache.TryGetValue(key, out var r)) return r;
        r = _d.Platform == Platform.Linux ? PosixAccess.Evaluate(_d, accountId, path) : WindowsAccess.Evaluate(_d, accountId, path, network);
        _cache[key] = r;
        return r;
    }

    public IEnumerable<Principal> Accounts() =>
        _d.Platform == Platform.Linux
            ? _d.Principals.Where(p => p.Kind == PrincipalKind.User && p.Resolved && (p.Uid >= 1000 || p.Uid == 0) && p.Uid != 65534)
            : _d.Principals.Where(p => p.Kind == PrincipalKind.User && p.Resolved);

    /// <summary>Every principal with any access to the object, how they got it, and SSH key holders on Linux.</summary>
    public List<PrincipalAccess> ObjectView(string path, bool network = false)
    {
        var list = new List<PrincipalAccess>();
        var keysSeen = new Dictionary<string, PrincipalAccess>();
        foreach (var a in Accounts())
        {
            var r = Evaluate(a.Id, path, network);
            var granted = r.Rights.Values.Where(x => x.Allowed).Select(x => x.Right).ToList();
            if (granted.Count == 0 || (granted.Count == 1 && granted[0] == Right.ChangePermissions && _d.Platform == Platform.Windows)) continue;
            var best = r.Rights.Values.Where(x => x.Allowed).OrderBy(x => x.Right == Right.Read ? 0 : 1).First();
            list.Add(new PrincipalAccess { PrincipalId = a.Id, Name = a.Name, Rights = granted, How = best.Reason, Chain = best.Chain });

            if (_d.Platform == Platform.Linux)
                foreach (var k in _d.SshKeys.Where(k => k.AccountId == a.Id))
                {
                    // one authorized_keys file can serve several accounts (same home folder): list the key once, naming every account
                    if (keysSeen.TryGetValue(k.Fingerprint, out var seen)) { seen.How += $" and {a.Name}"; continue; }
                    var pa = new PrincipalAccess
                    {
                        PrincipalId = $"sshkey:{k.Fingerprint}", Name = $"SSH key {Short(k.Fingerprint)}" + (k.Comment is { Length: > 0 } c ? $" ({c})" : ""),
                        Kind = "ssh-key", Rights = granted, How = $"Key in {k.File} lets its holder act as {a.Name}",
                        Chain = new List<string> { $"key {Short(k.Fingerprint)}", $"authorized for {a.Name}" }.Concat(best.Chain.Skip(1)).ToList()
                    };
                    keysSeen[k.Fingerprint] = pa;
                    list.Add(pa);
                }
        }
        if (_d.Platform == Platform.Linux)
        {
            var anyone = PosixAccess.Evaluate(_d, PosixIdentity.Anyone(), path);
            var g = anyone.Rights.Values.Where(x => x.Allowed && x.Right != Right.TakeOwnership).Select(x => x.Right).ToList();
            if (g.Count > 0) list.Add(new PrincipalAccess { PrincipalId = "linux:other", Name = "anyone (other)", Kind = "broad", Rights = g, How = "Other entry", Chain = anyone.Rights[g[0]].Chain });
        }
        else
        {
            // Domain groups are named in the ACL but their members live in Active Directory: list the group itself, so a review
            // sees the access even though the people behind it are not in the scan.
            foreach (var dg in _d.Principals.Where(p => p.Kind == PrincipalKind.Group && _d.IsUnexpandedGroup(p.Id)))
            {
                var r = WindowsAccess.Evaluate(_d, WinIdentity.Only(_d, dg.Name, dg.Id), path);
                var rights = r.Rights.Values.Where(x => x.Allowed).Select(x => x.Right).ToList();
                if (rights.Count == 0) continue;
                list.Add(new PrincipalAccess
                {
                    PrincipalId = dg.Id, Name = dg.Name, Kind = "group", Rights = rights,
                    How = r.Rights[rights[0]].Reason + "; its members are in the domain and were not read", Chain = r.Rights[rights[0]].Chain
                });
            }
            var everyone = WindowsAccess.Evaluate(_d, WinIdentity.Only(_d, "Everyone", WellKnown.Everyone), path);
            var g = everyone.Rights.Values.Where(x => x.Allowed).Select(x => x.Right).ToList();
            if (g.Count > 0) list.Add(new PrincipalAccess { PrincipalId = WellKnown.Everyone, Name = "Everyone", Kind = "broad", Rights = g, How = everyone.Rights[g[0]].Reason, Chain = everyone.Rights[g[0]].Chain });
        }
        return list;
    }

    public static string Short(string fp) => fp.Length > 20 ? fp[..20] + "…" : fp;
}
