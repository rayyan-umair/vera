using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vera.Core;

namespace Vera.Bundle;

public sealed class BundleManifest
{
    public string Format { get; set; } = "vera-bundle/1";
    public string ScanId { get; set; } = "";
    public string HostId { get; set; } = "";
    public string HostName { get; set; } = "";
    public Platform Platform { get; set; }
    public string Os { get; set; } = "";
    public string? Kernel { get; set; }
    public string CollectorVersion { get; set; } = "";
    public string RanAs { get; set; } = "";
    public bool Elevated { get; set; }
    public List<string> Roots { get; set; } = new();
    public DateTimeOffset Started { get; set; }
    public DateTimeOffset Finished { get; set; }
    public string SnapshotHash { get; set; } = "";
    public Dictionary<string, int> Counts { get; set; } = new();
}

public sealed class BundleVerification
{
    public bool ChecksumsOk { get; set; }
    public bool? SignatureOk { get; set; }
    public List<string> Problems { get; set; } = new();
    public bool Ok => ChecksumsOk && SignatureOk != false;
}

/// <summary>
/// A .vbundle is a zip: manifest.json, one gzip JSON-lines file per table, SHA256SUMS, and optionally
/// SHA256SUMS.sig (ECDSA P-256 over SHA256SUMS) with the signer's public key. Bundles import the same way
/// whether they came from a local scan, an SSH run or a file copied by hand.
/// </summary>
public static class ScanBundle
{
    private static readonly string[] Tables = { "host", "scan", "objects", "sets", "streams", "shares", "mounts", "principals", "memberships", "sudo", "sshkeys", "errors", "events" };

    public static void Write(ScanData d, string path, ECDsa? signer = null)
    {
        var files = new System.Collections.Concurrent.ConcurrentDictionary<string, byte[]>(StringComparer.Ordinal);
        // Each table is serialised straight to UTF-8 into its own gzip stream; the large tables compress in parallel.
        void Lines<T>(string name, IEnumerable<T> items)
        {
            using var ms = new MemoryStream();
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, true))
            using (var w = new Utf8JsonWriter(gz, new JsonWriterOptions { Encoder = Json.Compact.Encoder, SkipValidation = true }))
                foreach (var it in items)
                {
                    JsonSerializer.Serialize(w, it, Json.Compact);
                    w.Flush(); gz.WriteByte((byte)'\n'); w.Reset(gz);
                }
            files[name + ".jsonl.gz"] = ms.ToArray();
        }
        var big = Task.Run(() => Lines("objects", d.Objects));
        Lines("host", new[] { d.Host });
        Lines("scan", new[] { d.Scan });
        Lines("sets", d.Sets.Values);
        Lines("streams", d.Streams);
        Lines("shares", d.Shares);
        Lines("mounts", d.Mounts);
        Lines("principals", d.Principals);
        Lines("memberships", d.Memberships);
        Lines("sudo", d.SudoRules);
        Lines("sshkeys", d.SshKeys);
        Lines("errors", d.Errors);
        Lines("events", d.Events);
        big.Wait();
        var manifest = new BundleManifest
        {
            ScanId = d.Scan.Id, HostId = d.Host.Id, HostName = d.Host.Name, Platform = d.Platform, Os = d.Host.OsVersion, Kernel = d.Host.Kernel,
            CollectorVersion = d.Scan.CollectorVersion, RanAs = d.Scan.RanAs, Elevated = d.Scan.Elevated, Roots = d.Scan.Roots,
            Started = d.Scan.Started, Finished = d.Scan.Finished, SnapshotHash = d.Scan.Hash ?? Canonical.SnapshotHash(d),
            Counts = new() { ["objects"] = d.Objects.Count, ["permissionSets"] = d.Sets.Count, ["principals"] = d.Principals.Count, ["errors"] = d.Errors.Count, ["events"] = d.Events.Count, ["shares"] = d.Shares.Count, ["sudoRules"] = d.SudoRules.Count, ["sshKeys"] = d.SshKeys.Count }
        };
        files["manifest.json"] = Encoding.UTF8.GetBytes(Json.Write(manifest));
        var sums = new StringBuilder();
        var ordered = new SortedDictionary<string, byte[]>(files, StringComparer.Ordinal);
        foreach (var (name, bytes) in ordered) sums.Append(Hashing.Sha256Hex(bytes)).Append("  ").Append(name).Append('\n');
        var sumBytes = Encoding.UTF8.GetBytes(sums.ToString());

        // written under another name and moved into place, so a full disk never leaves half a bundle that looks whole
        var part = path + ".part";
        if (File.Exists(part)) File.Delete(part);
        try
        {
            using (var zip = ZipFile.Open(part, ZipArchiveMode.Create))
            {
                foreach (var (name, bytes) in ordered) Add(zip, name, bytes);
                Add(zip, "SHA256SUMS", sumBytes);
                if (signer is not null)
                {
                    Add(zip, "SHA256SUMS.sig", signer.SignData(sumBytes, HashAlgorithmName.SHA256));
                    Add(zip, "signer.pub.pem", Encoding.ASCII.GetBytes(signer.ExportSubjectPublicKeyInfoPem()));
                }
            }
            File.Move(part, path, overwrite: true);
        }
        catch { try { File.Delete(part); } catch (IOException) { } throw; }
    }

    private static void Add(ZipArchive zip, string name, byte[] bytes)
    {
        var e = zip.CreateEntry(name, CompressionLevel.NoCompression);
        e.LastWriteTime = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using var s = e.Open();
        s.Write(bytes);
    }

    public static BundleVerification Verify(string path, string? trustedPublicKeyPem = null)
    {
        var v = new BundleVerification();
        ZipArchive opened;
        try { opened = ZipFile.OpenRead(path); }
        catch (InvalidDataException) { v.Problems.Add($"{Path.GetFileName(path)} is not a VERA bundle, or is damaged"); return v; }
        using var zip = opened;
        var entries = zip.Entries.ToDictionary(e => e.FullName, Read);
        if (!entries.TryGetValue("SHA256SUMS", out var sums)) { v.Problems.Add("SHA256SUMS missing"); return v; }
        var listed = new HashSet<string>();
        foreach (var line in Encoding.UTF8.GetString(sums).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = line.Split("  ", 2);
            if (parts.Length != 2) { v.Problems.Add("SHA256SUMS has a malformed line"); continue; }
            listed.Add(parts[1]);
            if (!entries.TryGetValue(parts[1], out var b)) { v.Problems.Add($"{parts[1]} listed but missing"); continue; }
            if (Hashing.Sha256Hex(b) != parts[0]) v.Problems.Add($"{parts[1]} does not match its checksum");
        }
        foreach (var name in entries.Keys.Where(n => n is not ("SHA256SUMS" or "SHA256SUMS.sig" or "signer.pub.pem") && !listed.Contains(n)))
            v.Problems.Add($"{name} is not covered by SHA256SUMS");
        v.ChecksumsOk = v.Problems.Count == 0;
        if (entries.TryGetValue("SHA256SUMS.sig", out var sig))
        {
            var pem = trustedPublicKeyPem ?? (entries.TryGetValue("signer.pub.pem", out var pk) ? Encoding.ASCII.GetString(pk) : null);
            if (pem is null) { v.SignatureOk = false; v.Problems.Add("Signature present but no public key"); }
            else
            {
                using var ec = ECDsa.Create();
                ec.ImportFromPem(pem);
                v.SignatureOk = ec.VerifyData(sums, sig, HashAlgorithmName.SHA256);
                if (v.SignatureOk == false) v.Problems.Add("Signature does not verify");
                if (trustedPublicKeyPem is null) v.Problems.Add("Signature checked against the key inside the bundle; pass a trusted key to prove who signed it");
            }
        }
        else if (trustedPublicKeyPem is not null)
        {
            // a key was given to prove who made this: removing the signature must not turn a failure into a pass
            v.SignatureOk = false;
            v.Problems.Add("Not signed, so the given key proves nothing about it");
        }
        return v;
    }

    public static ScanData Read(string path, bool requireValid = true)
    {
        var v = Verify(path);
        if (requireValid && !v.ChecksumsOk) throw new InvalidDataException("Bundle failed verification: " + string.Join("; ", v.Problems));
        using var zip = ZipFile.OpenRead(path);
        List<T> L<T>(string name)
        {
            var e = zip.GetEntry(name + ".jsonl.gz");
            if (e is null) return new();
            using var gz = new GZipStream(e.Open(), CompressionMode.Decompress);
            using var r = new StreamReader(gz, Encoding.UTF8);
            var list = new List<T>();
            string? line;
            while ((line = r.ReadLine()) is not null) if (line.Length > 0) list.Add(JsonSerializer.Deserialize<T>(line, Json.Compact)!);
            return list;
        }
        var d = new ScanData
        {
            Host = L<HostInfo>("host").Single(), Scan = L<ScanInfo>("scan").Single(), Objects = L<FsObject>("objects"),
            Sets = L<PermissionSet>("sets").ToDictionary(s => s.Hash), Streams = L<StreamInfo>("streams"), Shares = L<ShareInfo>("shares"),
            Mounts = L<MountInfo>("mounts"), Principals = L<Principal>("principals"), Memberships = L<Membership>("memberships"),
            SudoRules = L<SudoRule>("sudo"), SshKeys = L<SshKey>("sshkeys"), Errors = L<ScanError>("errors"), Events = L<TimelineEvent>("events")
        };
        d.Reindex();
        return d;
    }

    public static BundleManifest Manifest(string path)
    {
        using var zip = ZipFile.OpenRead(path);
        return Json.Read<BundleManifest>(Encoding.UTF8.GetString(Read(zip.GetEntry("manifest.json")!)));
    }

    private static byte[] Read(ZipArchiveEntry e)
    {
        using var s = e.Open();
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }

    public static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);
}
