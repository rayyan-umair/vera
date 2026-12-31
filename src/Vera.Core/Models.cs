using System.Text.Json.Serialization;

namespace Vera.Core;

// ───────────────────────────── enums ─────────────────────────────

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum Platform { Windows, Linux }

/// <summary>Numeric value is the risk-scoring impact (Unclassified scores as Internal).</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum Classification { Unclassified = 0, Public = 1, Internal = 2, Confidential = 4, Restricted = 5 }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum Rating { Low, Medium, High, Critical }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FindingStatus
{
    Open, RemediationPlanned, Remediated, Verified, Closed, RiskAccepted, VerificationFailed, Reopened
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ObjectType { File, Directory, Symlink, Other }

[Flags]
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ObjAttr
{
    None = 0, Hidden = 1, System = 2, Immutable = 4, AppendOnly = 8, ReparsePoint = 16, Encrypted = 32,
    /// <summary>Recorded only so effective access can walk to it; outside the scan root, never a rule target.</summary>
    Ancestor = 64
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ExecFormat { None, Elf, Pe, Script }

/// <summary>Windows ACE kinds and POSIX ACL tags share one enum so one Entry table serves both platforms.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EntryKind { Allow, Deny, AuditSuccess, AuditFailure, UserObj, User, GroupObj, Group, Mask, Other }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum PrincipalKind { User, Group, WellKnown }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ShareProtocol { Smb, Samba, Nfs }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TargetType { Object, Share, Host, Account, Group, SudoRule }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum Right { Read, Write, Execute, Modify, Delete, ChangePermissions, TakeOwnership }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TimelineSource { SnapshotDiff, Timestamp, WindowsSecurityLog, Auditd, Journald, AuthLog, Wtmp }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum Confidence { Certain, Exact, Approximate }

// ───────────────────────────── permissions ─────────────────────────────

/// <summary>
/// One ACE (Windows) or one POSIX ACL entry (Linux). Linux mode bits are always expressed as
/// UserObj / GroupObj / Other entries, so a file without an extended ACL still has three entries.
/// </summary>
public sealed class PermissionEntry
{
    public int Ordinal { get; set; }
    public string PrincipalId { get; set; } = "";
    public EntryKind Kind { get; set; }
    /// <summary>POSIX default ACL entry (applies to new children), never to the object itself.</summary>
    public bool IsDefault { get; set; }
    /// <summary>Windows: raw access mask. Linux: rwx as 4/2/1.</summary>
    public uint Bits { get; set; }
    /// <summary>Windows ACE flags (OI=1, CI=2, NP=4, IO=8, INHERITED=0x10).</summary>
    public uint Flags { get; set; }
    public bool IsInherited { get; set; }

    public PermissionEntry Clone() => (PermissionEntry)MemberwiseClone();
}

public static class AceFlags
{
    public const uint ObjectInherit = 0x01, ContainerInherit = 0x02, NoPropagate = 0x04, InheritOnly = 0x08, Inherited = 0x10;
}

/// <summary>A unique security descriptor (Windows) or mode+ACL+owner combination (Linux), stored once by hash.</summary>
public sealed class PermissionSet
{
    public string Hash { get; set; } = "";
    public Platform Platform { get; set; }
    public string? OwnerId { get; set; }
    public string? GroupId { get; set; }
    /// <summary>Linux: full st_mode permission bits incl. setuid/setgid/sticky (07777). Windows: 0.</summary>
    public int Mode { get; set; }
    /// <summary>Windows: DACL protected (inheritance disabled).</summary>
    public bool Protected { get; set; }
    public bool NullDacl { get; set; }
    public bool Canonical { get; set; } = true;
    public bool HasSacl { get; set; }
    /// <summary>False when the SACL (Windows) could not be read for lack of privilege.</summary>
    public bool SaclRead { get; set; } = true;
    public List<PermissionEntry> Entries { get; set; } = new();
    public List<PermissionEntry> DefaultEntries { get; set; } = new();
    public List<PermissionEntry> AuditEntries { get; set; } = new();
    /// <summary>SDDL (Windows) or getfacl-style text (Linux), for evidence display.</summary>
    public string? Raw { get; set; }

    public bool HasExtendedAcl => Entries.Any(e => e.Kind is EntryKind.User or EntryKind.Group or EntryKind.Mask);
    public bool HasDefaultAcl => DefaultEntries.Count > 0;

    public string ComputeHash() => Hashing.Sha256Hex(Vera.Core.Canonical.Json(new
    {
        Platform, OwnerId, GroupId, Mode, Protected, NullDacl,
        E = Entries.Select(e => new { e.PrincipalId, e.Kind, e.Bits, e.Flags, e.IsInherited }),
        D = DefaultEntries.Select(e => new { e.PrincipalId, e.Kind, e.Bits }),
        A = AuditEntries.Select(e => new { e.PrincipalId, e.Kind, e.Bits, e.Flags }),
        HasSacl, SaclRead
    }));
}

// ───────────────────────────── scanned objects ─────────────────────────────

public sealed class FsObject
{
    public string Path { get; set; } = "";
    /// <summary>Base64 of the raw name bytes when the Linux path is not valid UTF-8.</summary>
    public string? PathBytes { get; set; }
    public string? ParentPath { get; set; }
    public ObjectType Type { get; set; }
    public long Size { get; set; }
    public long Mtime { get; set; }
    public long Ctime { get; set; }
    public long? Btime { get; set; }
    public ObjAttr Attributes { get; set; }
    public string? Capabilities { get; set; }
    public string? SelinuxLabel { get; set; }
    public string? LinkTarget { get; set; }
    public ExecFormat Exec { get; set; }
    public string? Package { get; set; }
    public string SetHash { get; set; } = "";
    public ulong Device { get; set; }
    public int Depth { get; set; }

    [JsonIgnore] public string Name => PathUtil.Name(Path);
    [JsonIgnore] public bool IsHidden => (Attributes & ObjAttr.Hidden) != 0;
    [JsonIgnore] public bool IsAncestor => (Attributes & ObjAttr.Ancestor) != 0;
    [JsonIgnore] public bool IsDir => Type == ObjectType.Directory;
    /// <summary>
    /// A hidden, system junction such as "My Music" in C:\Users\Public\Documents: Windows creates these for old programs,
    /// with inheritance off and Everyone denied listing so nothing loops through them. Their ACLs are Windows' own design.
    /// </summary>
    [JsonIgnore] public bool IsCompatJunction => IsDir && (Attributes & (ObjAttr.ReparsePoint | ObjAttr.Hidden | ObjAttr.System)) == (ObjAttr.ReparsePoint | ObjAttr.Hidden | ObjAttr.System);
}

public sealed class StreamInfo
{
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public long Size { get; set; }
    public ExecFormat Exec { get; set; }
}

public sealed class ShareInfo
{
    public ShareProtocol Protocol { get; set; }
    public string Name { get; set; } = "";
    public string LocalPath { get; set; } = "";
    /// <summary>Windows share ACL (SMB). Null for Samba/NFS.</summary>
    public string? SetHash { get; set; }
    public bool GuestOk { get; set; }
    public bool Writable { get; set; }
    public List<string> Clients { get; set; } = new();
    public bool ReadWriteToAny { get; set; }
    public bool NoRootSquash { get; set; }
    public Dictionary<string, string> Options { get; set; } = new();
    [JsonIgnore] public string Key => $"{Protocol.ToString().ToLowerInvariant()}:{Name}";
}

public sealed class MountInfo
{
    public string Mountpoint { get; set; } = "";
    public string FsType { get; set; } = "";
    public string Source { get; set; } = "";
    public List<string> Options { get; set; } = new();
    public bool Has(string opt) => Options.Contains(opt);
}

public sealed class Principal
{
    /// <summary>A SID on Windows; "uid:N" or "gid:N" on Linux.</summary>
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public PrincipalKind Kind { get; set; }
    public bool Enabled { get; set; } = true;
    public bool Locked { get; set; }
    public bool Expired { get; set; }
    public string? Shell { get; set; }
    public string? Home { get; set; }
    public long? LastLogon { get; set; }
    public bool Resolved { get; set; } = true;
    public int? Uid { get; set; }
    public int? Gid { get; set; }
    [JsonIgnore] public bool HasLoginShell => Shell is not null && !Shell.EndsWith("nologin") && !Shell.EndsWith("/false") && Shell != "";
}

public sealed class Membership
{
    public string GroupId { get; set; } = "";
    public string MemberId { get; set; } = "";
}

public sealed class SudoRule
{
    public string SourceFile { get; set; } = "";
    public int Line { get; set; }
    /// <summary>As written: "john", "%sudo", "ALL".</summary>
    public string Who { get; set; } = "";
    public List<string> PrincipalIds { get; set; } = new();
    public string RunAs { get; set; } = "";
    public List<string> Commands { get; set; } = new();
    public bool NoPasswd { get; set; }
    public string Text { get; set; } = "";
    [JsonIgnore] public bool AllCommands => Commands.Any(c => c == "ALL");
    [JsonIgnore] public string Key => $"{SourceFile}:{Line}";
}

public sealed class SshKey
{
    public string AccountId { get; set; } = "";
    public string File { get; set; } = "";
    public string KeyType { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string? Options { get; set; }
    public string? Comment { get; set; }
    public int FileMode { get; set; }
    public int DirMode { get; set; }
    public string? FileOwnerId { get; set; }
    public string? DirOwnerId { get; set; }
}

public sealed class ScanError
{
    public string Path { get; set; } = "";
    public string Operation { get; set; } = "";
    public int Code { get; set; }
    public string Message { get; set; } = "";
}

public sealed class AuditWatch
{
    public string Path { get; set; } = "";
    public string Perms { get; set; } = "";
    public string? Key { get; set; }
}

public sealed class AuditState
{
    /// <summary>Windows: File System subcategory audits Success. Linux: auditd running.</summary>
    public bool Enabled { get; set; }
    public bool Installed { get; set; }
    /// <summary>Windows: Security log maximum size. Linux: max_log_file × num_logs.</summary>
    public long LogCapacityBytes { get; set; }
    public bool JournalPersistent { get; set; } = true;
    public bool ConfigReadable { get; set; } = true;
    public List<AuditWatch> Watches { get; set; } = new();
    public long? OldestEvent { get; set; }
}

public sealed class HostInfo
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public Platform Platform { get; set; }
    public string OsVersion { get; set; } = "";
    public string? Distro { get; set; }
    public string? Kernel { get; set; }
    public string? Domain { get; set; }
    public string? SelinuxMode { get; set; }
    public bool AppArmor { get; set; }
    public AuditState Audit { get; set; } = new();
    /// <summary>Linux: root's PATH. Windows: machine PATH.</summary>
    public List<string> RootPath { get; set; } = new();
    /// <summary>Linux: sudo secure_path.</summary>
    public List<string> SecurePath { get; set; } = new();
}

public sealed class ScanInfo
{
    public string Id { get; set; } = "";
    public string HostId { get; set; } = "";
    public List<string> Roots { get; set; } = new();
    public DateTimeOffset Started { get; set; }
    public DateTimeOffset Finished { get; set; }
    public string CollectorVersion { get; set; } = "";
    public string RanAs { get; set; } = "";
    public bool Elevated { get; set; }
    public int? DepthLimit { get; set; }
    public List<string> Exclusions { get; set; } = new();
    public string Status { get; set; } = "complete";
    public string? Hash { get; set; }
    public string? Label { get; set; }
}

public sealed class TimelineEvent
{
    public string HostId { get; set; } = "";
    public string? Path { get; set; }
    public string? AccountId { get; set; }
    public string? Account { get; set; }
    public DateTimeOffset Time { get; set; }
    public TimelineSource Source { get; set; }
    public string EventType { get; set; } = "";
    public string Detail { get; set; } = "";
    public Confidence Confidence { get; set; }
}

// ───────────────────────────── GRC records ─────────────────────────────

/// <summary>What one rule saw in one scan. Becomes or updates a Finding through the register.</summary>
public sealed class Observation
{
    public string RuleId { get; set; } = "";
    public TargetType TargetType { get; set; }
    public string TargetKey { get; set; } = "";
    public string? PrincipalId { get; set; }
    /// <summary>Path whose classification sets the impact (may differ from TargetKey for host or account findings).</summary>
    public string? ImpactPath { get; set; }
    public Classification? ImpactOverride { get; set; }
    public string Title { get; set; } = "";
    public Dictionary<string, string> Evidence { get; set; } = new();
    public int AffectedCount { get; set; } = 1;
    public List<string> AffectedSample { get; set; } = new();
    public string Recommendation { get; set; } = "";
    public string? Remediation { get; set; }
    public bool NetworkExposed { get; set; }
}

public sealed class Finding
{
    public string Id { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string HostId { get; set; } = "";
    public string RuleId { get; set; } = "";
    public string Source { get; set; } = "rule";
    public TargetType TargetType { get; set; }
    public string TargetKey { get; set; } = "";
    public string? PrincipalId { get; set; }
    public string Title { get; set; } = "";
    public FindingStatus Status { get; set; }
    public string? Owner { get; set; }
    public DateOnly? DueDate { get; set; }
    public DateTimeOffset Created { get; set; }
    public DateTimeOffset? ClosedOn { get; set; }
    public string? LastNote { get; set; }
    /// <summary>Access-review findings: the scan the reviewer decided on. Only a later scan can prove the removal.</summary>
    public string? RaisedInScan { get; set; }
}

public sealed class FindingInstance
{
    public string FindingId { get; set; } = "";
    public string ScanId { get; set; } = "";
    public int Impact { get; set; }
    public int Likelihood { get; set; }
    public int Score { get; set; }
    public Rating Rating { get; set; }
    public Classification Classification { get; set; }
    public string EvidenceJson { get; set; } = "{}";
    public int AffectedCount { get; set; }
    public string Recommendation { get; set; } = "";
    public string? Remediation { get; set; }
}

public sealed class FindingEvent
{
    public string FindingId { get; set; } = "";
    public DateTimeOffset Time { get; set; }
    public string Actor { get; set; } = "";
    public FindingStatus? From { get; set; }
    public FindingStatus To { get; set; }
    public string? Note { get; set; }
}

public sealed class RiskAcceptance
{
    public string FindingId { get; set; } = "";
    public string Justification { get; set; } = "";
    public string Approver { get; set; } = "";
    public DateTimeOffset AcceptedOn { get; set; }
    public DateOnly Expires { get; set; }
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ReviewChoice { Keep, Remove, NeedsClarification }

public sealed class ReviewDecision
{
    public string Id { get; set; } = "";
    public string HostId { get; set; } = "";
    public string ScanId { get; set; } = "";
    public string Path { get; set; } = "";
    public string PrincipalId { get; set; } = "";
    public ReviewChoice Decision { get; set; }
    public string? Comment { get; set; }
    public string Reviewer { get; set; } = "";
    public DateTimeOffset DecidedOn { get; set; }
}

public sealed class ClassificationTag
{
    public string HostId { get; set; } = "";
    public string Path { get; set; } = "";
    public Classification Level { get; set; }
    public string SetBy { get; set; } = "";
    public DateTimeOffset SetOn { get; set; }
}

// ───────────────────────────── access results ─────────────────────────────

public sealed class AccessDecision
{
    public Right Right { get; set; }
    public bool Allowed { get; set; }
    public string Reason { get; set; } = "";
    /// <summary>Human-readable why-chain, from the account to the deciding entry.</summary>
    public List<string> Chain { get; set; } = new();
    public PermissionEntry? Decider { get; set; }
    /// <summary>Object holding the decider (a traversal blocker, a parent folder for Delete, an ancestor for inherited ACEs).</summary>
    public string? DecidingPath { get; set; }
}

public sealed class AccessResult
{
    public string AccountId { get; set; } = "";
    public string AccountName { get; set; } = "";
    public string Path { get; set; } = "";
    public Platform Platform { get; set; }
    public string Mode { get; set; } = "Local";
    public Dictionary<Right, AccessDecision> Rights { get; set; } = new();
    public List<string> Notes { get; set; } = new();
    public bool Allowed(Right r) => Rights.TryGetValue(r, out var d) && d.Allowed;
}
