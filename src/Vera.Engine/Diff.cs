using Vera.Core;

namespace Vera.Engine;

public enum DiffKind { Added, Removed, PermissionsChanged, OwnerChanged, ModeChanged, AttributesChanged, CapabilitiesChanged, ContentChanged, HiddenAppeared }

public sealed class DiffItem
{
    public string Path { get; set; } = "";
    public DiffKind Kind { get; set; }
    public string? Before { get; set; }
    public string? After { get; set; }
    public string Detail { get; set; } = "";
}

/// <summary>Compares two snapshots of the same host. Drives the Timeline and the "new since" filter.</summary>
public static class SnapshotDiff
{
    public static List<DiffItem> Compare(ScanData before, ScanData after)
    {
        var items = new List<DiffItem>();
        var cmp = after.Platform == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var a = before.Objects.Where(o => !o.IsAncestor).ToDictionary(o => o.Path, cmp);
        var b = after.Objects.Where(o => !o.IsAncestor).ToDictionary(o => o.Path, cmp);
        foreach (var (p, o) in b)
        {
            if (!a.TryGetValue(p, out var old))
            {
                items.Add(new DiffItem { Path = p, Kind = o.IsHidden || PathUtil.IsOddName(o.Name) ? DiffKind.HiddenAppeared : DiffKind.Added, After = Describe(after, o), Detail = $"New {o.Type.ToString().ToLowerInvariant()}" + (o.IsHidden ? " (hidden)" : "") });
                continue;
            }
            if (old.SetHash != o.SetHash)
            {
                var s0 = before.SetOf(old); var s1 = after.SetOf(o);
                if (s0.OwnerId != s1.OwnerId || s0.GroupId != s1.GroupId)
                    items.Add(new DiffItem { Path = p, Kind = DiffKind.OwnerChanged, Before = $"{before.NameOf(s0.OwnerId)}:{before.NameOf(s0.GroupId)}", After = $"{after.NameOf(s1.OwnerId)}:{after.NameOf(s1.GroupId)}", Detail = "Owner or group changed" });
                if (after.Platform == Platform.Linux && s0.Mode != s1.Mode)
                    items.Add(new DiffItem { Path = p, Kind = DiffKind.ModeChanged, Before = Modes.ToString(s0.Mode, o.Type, s0.HasExtendedAcl), After = Modes.ToString(s1.Mode, o.Type, s1.HasExtendedAcl), Detail = "Mode changed" });
                var e0 = EntriesText(before, s0); var e1 = EntriesText(after, s1);
                if (e0 != e1 && !(after.Platform == Platform.Linux && s0.Mode != s1.Mode && !s0.HasExtendedAcl && !s1.HasExtendedAcl))
                    items.Add(new DiffItem { Path = p, Kind = DiffKind.PermissionsChanged, Before = e0, After = e1, Detail = DescribeEntryChange(before, after, s0, s1) });
            }
            if (old.Attributes != o.Attributes)
                items.Add(new DiffItem { Path = p, Kind = DiffKind.AttributesChanged, Before = old.Attributes.ToString(), After = o.Attributes.ToString(), Detail = "Attributes changed" });
            if (old.Capabilities != o.Capabilities)
                items.Add(new DiffItem { Path = p, Kind = DiffKind.CapabilitiesChanged, Before = old.Capabilities ?? "(none)", After = o.Capabilities ?? "(none)", Detail = "File capabilities changed" });
            if (o.Type == ObjectType.File && (old.Mtime != o.Mtime || old.Size != o.Size))
                items.Add(new DiffItem { Path = p, Kind = DiffKind.ContentChanged, Before = $"{old.Size} bytes", After = $"{o.Size} bytes", Detail = "Content changed" });
        }
        foreach (var (p, o) in a)
            if (!b.ContainsKey(p) && after.IsWithinRoots(p) && !after.IsErrorAt(p))
                items.Add(new DiffItem { Path = p, Kind = DiffKind.Removed, Before = Describe(before, o), Detail = $"{o.Type} removed" });
        return items.OrderBy(i => i.Path, StringComparer.Ordinal).ToList();
    }

    private static string Describe(ScanData d, FsObject o)
    {
        var s = d.SetOf(o);
        return d.Platform == Platform.Linux ? $"{Modes.ToString(s.Mode, o.Type, s.HasExtendedAcl)} {d.NameOf(s.OwnerId)}:{d.NameOf(s.GroupId)}" : $"owner {d.NameOf(s.OwnerId)}, {s.Entries.Count} ACEs";
    }

    private static string EntriesText(ScanData d, PermissionSet s) =>
        string.Join(", ", s.Entries.Where(e => d.Platform == Platform.Windows ? !e.IsInherited : e.Kind is EntryKind.User or EntryKind.Group or EntryKind.Mask)
                                   .Select(e => d.Platform == Platform.Linux ? Access.PosixAccess.Describe(d, e) : $"{e.Kind} {d.NameOf(e.PrincipalId)} {Access.FileRights.Describe(e.Bits)}"))
        + (s.HasDefaultAcl ? $" [default: {s.DefaultEntries.Count}]" : "");

    private static string DescribeEntryChange(ScanData d0, ScanData d1, PermissionSet s0, PermissionSet s1)
    {
        var a = s0.Entries.Select(e => $"{e.Kind}|{e.PrincipalId}|{e.Bits}").ToHashSet();
        var b = s1.Entries.Select(e => $"{e.Kind}|{e.PrincipalId}|{e.Bits}").ToHashSet();
        var added = b.Except(a).Count(); var removed = a.Except(b).Count();
        var parts = new List<string>();
        if (added > 0) parts.Add($"{added} entr{(added == 1 ? "y" : "ies")} added");
        if (removed > 0) parts.Add($"{removed} removed");
        if (s0.Protected != s1.Protected) parts.Add(s1.Protected ? "inheritance disabled" : "inheritance enabled");
        if (s0.HasDefaultAcl != s1.HasDefaultAcl) parts.Add(s1.HasDefaultAcl ? "default ACL added" : "default ACL removed");
        return parts.Count == 0 ? "Permissions changed" : string.Join(", ", parts);
    }

    public static IEnumerable<TimelineEvent> ToTimeline(ScanData before, ScanData after, IEnumerable<DiffItem> items) =>
        items.Select(i => new TimelineEvent
        {
            HostId = after.Host.Id, Path = i.Path, Time = after.Scan.Finished, Source = TimelineSource.SnapshotDiff, Confidence = Confidence.Certain,
            EventType = i.Kind.ToString(), Detail = $"{i.Detail}{(i.Before is null ? "" : $": {i.Before}")}{(i.After is null ? "" : $" → {i.After}")} (between {before.Scan.Finished:yyyy-MM-dd HH:mm} and {after.Scan.Finished:yyyy-MM-dd HH:mm} UTC)"
        });

    /// <summary>File timestamps as approximate timeline entries.</summary>
    public static IEnumerable<TimelineEvent> Timestamps(ScanData d, FsObject o)
    {
        yield return new TimelineEvent { HostId = d.Host.Id, Path = o.Path, Time = Time.FromUnix(o.Mtime), Source = TimelineSource.Timestamp, Confidence = Confidence.Approximate, EventType = "Modified", Detail = "Last content change (mtime)" };
        if (d.Platform == Platform.Linux)
            yield return new TimelineEvent { HostId = d.Host.Id, Path = o.Path, Time = Time.FromUnix(o.Ctime), Source = TimelineSource.Timestamp, Confidence = Confidence.Approximate, EventType = "MetadataChanged", Detail = "Last metadata change (ctime): moves on chmod, chown, ACL and attribute changes" };
        if (o.Btime is { } bt)
            yield return new TimelineEvent { HostId = d.Host.Id, Path = o.Path, Time = Time.FromUnix(bt), Source = TimelineSource.Timestamp, Confidence = Confidence.Approximate, EventType = "Created", Detail = "Creation (birth) time" };
    }
}
