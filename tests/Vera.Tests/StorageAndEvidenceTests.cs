using System.IO.Compression;
using Vera.Ai;
using Vera.Bundle;
using Vera.Core;
using Vera.Data;
using Vera.Engine;
using Vera.Lab;
using Vera.Reports;

namespace Vera.Tests;

public static class BundleTests
{
    [Test]
    public static void Round_trip_keeps_the_snapshot_hash()
    {
        var d = WindowsLab.Build();
        var f = Path.GetTempFileName() + ".vbundle";
        ScanBundle.Write(d, f);
        var back = ScanBundle.Read(f);
        Assert.Equal(d.Scan.Hash, Canonical.SnapshotHash(back), "snapshot hash after round trip");
        Assert.Equal(d.Objects.Count, back.Objects.Count);
        File.Delete(f);
    }

    [Test]
    public static void Fast_snapshot_hash_matches_its_reference_definition()
    {
        // The streaming hash must equal the plain definition byte for byte, or old bundles stop verifying.
        var d = WindowsLab.Build();
        d.Objects.Add(new FsObject { Path = "C:\\Lab\\Ünïcode «quoted» \"x\" <tag> & \u0001", Type = ObjectType.File, Attributes = ObjAttr.Hidden | ObjAttr.System, Capabilities = null, LinkTarget = "é", SetHash = d.Objects[0].SetHash });
        using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        void Add(string s) { sha.AppendData(System.Text.Encoding.UTF8.GetBytes(s)); sha.AppendData("\n"u8); }
        Add(Canonical.Json(new { d.Host.Id, d.Host.Platform, d.Scan.Roots }));
        foreach (var o in d.Objects.OrderBy(o => o.Path, StringComparer.Ordinal)) Add(Canonical.ObjectLineReference(o));
        foreach (var s in d.Sets.Values.OrderBy(s => s.Hash, StringComparer.Ordinal)) Add(s.Hash);
        foreach (var x in d.Shares.OrderBy(s => s.Key, StringComparer.Ordinal)) Add(Canonical.Json(x));
        foreach (var x in d.Principals.OrderBy(p => p.Id, StringComparer.Ordinal)) Add(Canonical.Json(new { x.Id, x.Name, x.Kind, x.Enabled, x.Locked }));
        foreach (var x in d.Memberships.OrderBy(m => m.GroupId + "|" + m.MemberId, StringComparer.Ordinal)) Add(x.GroupId + "|" + x.MemberId);
        foreach (var x in d.SudoRules.OrderBy(r => r.Key, StringComparer.Ordinal)) Add(x.Text);
        foreach (var x in d.SshKeys.OrderBy(k => k.AccountId + k.Fingerprint, StringComparer.Ordinal)) Add(x.AccountId + "|" + x.Fingerprint);
        Assert.Equal(Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(), Canonical.SnapshotHash(d), "streaming vs reference snapshot hash");
    }

    [Test]
    public static void Tampering_is_detected_and_signatures_verify()
    {
        var d = WindowsLab.Build();
        var f = Path.GetTempFileName() + ".vbundle";
        using var key = ScanBundle.NewKey();
        ScanBundle.Write(d, f, key);
        Assert.True(ScanBundle.Verify(f, key.ExportSubjectPublicKeyInfoPem()).Ok, "signed bundle verifies with the trusted key");
        using var other = ScanBundle.NewKey();
        Assert.False(ScanBundle.Verify(f, other.ExportSubjectPublicKeyInfoPem()).Ok, "wrong key fails");
        using (var z = ZipFile.Open(f, ZipArchiveMode.Update))
        {
            var e = z.GetEntry("principals.jsonl.gz")!;
            e.Delete();
            using var s = z.CreateEntry("principals.jsonl.gz").Open();
            s.Write(new byte[] { 1, 2, 3 });
        }
        var v = ScanBundle.Verify(f);
        Assert.False(v.ChecksumsOk, "altered table detected");
        Assert.Throws<InvalidDataException>(() => ScanBundle.Read(f));
        File.Delete(f);
    }
}

public static class StoreTests
{
    [Test]
    public static void Scan_and_register_survive_the_database()
    {
        var db = Path.GetTempFileName();
        File.Delete(db);
        var d = WindowsLab.Build();
        var now = new DateTimeOffset(2026, 12, 11, 15, 0, 0, TimeSpan.Zero);
        using (var s = new VeraStore(db))
        {
            s.SaveScan(d);
            foreach (var t in WindowsLab.Tags(now)) s.Classify(t);
            var reg = new FindingRegister();
            Analyzer.Analyze(s.LoadScan(d.Scan.Id), reg, s.Classifications(), new RulesConfig(), new Baseline(), null, now);
            reg.Plan(reg.Findings[0].Id, "IT", new DateOnly(2027, 1, 1), "a", now);
            s.SaveRegister(reg);
            s.SaveQuery(new QueryDef { Id = "mine", Name = "Mine", Filter = System.Text.Json.Nodes.JsonNode.Parse("{\"field\":\"hidden\",\"eq\":true}"), BuiltIn = false });
        }
        using (var s = new VeraStore(db))
        {
            var back = s.LoadScan(d.Scan.Id);
            Assert.Equal(d.Scan.Hash, Canonical.SnapshotHash(back), "snapshot hash after the database");
            var reg = s.LoadRegister();
            Assert.Equal(FindingStatus.RemediationPlanned, reg.Findings[0].Status);
            Assert.Equal(new DateOnly(2027, 1, 1), reg.Findings[0].DueDate);
            Assert.True(reg.Instances.Count > 0 && reg.Events.Count > 0);
            Assert.Equal(7, s.Classifications().Count);
            Assert.Equal("hidden", s.SavedQueries().Single().Filter!["field"]!.GetValue<string>());
        }
        foreach (var f in Directory.GetFiles(Path.GetDirectoryName(db)!, Path.GetFileName(db) + "*")) File.Delete(f);
    }
}

public static class ReportTests
{
    [Test]
    public static void Evidence_pack_seals_and_detects_change()
    {
        var now = new DateTimeOffset(2026, 12, 11, 15, 0, 0, TimeSpan.Zero);
        var d = WindowsLab.Build();
        var reg = new FindingRegister();
        Analyzer.Analyze(d, reg, WindowsLab.Tags(now), new RulesConfig(), new Baseline(), null, now);
        var dir = Directory.CreateTempSubdirectory("vera-pack-").FullName;
        using var key = ScanBundle.NewKey();
        var files = ReportBuilder.EvidencePack(new ReportInput { Register = reg, Scans = new[] { d }, Now = now }, dir, Array.Empty<string>(), key);
        Assert.True(files.Contains("reports/executive-summary.html") && files.Contains("data/findings.csv"));
        Assert.True(ReportBuilder.VerifyPack(dir, key.ExportSubjectPublicKeyInfoPem()).ok, "fresh pack verifies");
        Assert.Contains("Critical", File.ReadAllText(Path.Combine(dir, "reports/executive-summary.html")));
        File.AppendAllText(Path.Combine(dir, "data/findings.csv"), "F-9999,forged\r\n");
        var (ok, problems) = ReportBuilder.VerifyPack(dir);
        Assert.False(ok);
        Assert.Contains("data/findings.csv changed", string.Join(";", problems));
        Directory.Delete(dir, true);
    }

    [Test]
    public static void Control_strings_expand_to_controls()
    {
        Assert.Equal("ISO 5.15|ISO 8.3|CIS 3.3", string.Join("|", ReportBuilder.Controls("ISO 5.15, 8.3 · CIS 3.3")));
    }
}

public static class AiTests
{
    [Test]
    public static void Redaction_is_stable_and_reversible()
    {
        var d = WindowsLab.Build();
        var r = Redactor.For(d);
        var text = @"WIN-LAB-01\John can modify C:\Lab\Finance\Payroll via WIN-LAB-01\Payroll-Access; SID " + WindowsLab.John + " from 10.1.2.3";
        var red = r.Redact(text);
        Assert.False(red.Contains("John") || red.Contains(@"C:\Lab") || red.Contains("10.1.2.3") || red.Contains("S-1-5-21"), "nothing identifying leaks: " + red);
        Assert.Equal(red, r.Redact(text), "same input, same placeholders");
        Assert.Equal(text, r.Restore(red));
    }

    [Test]
    public static void Paths_with_spaces_and_bare_account_names_do_not_leave_the_machine()
    {
        var d = WindowsLab.Build();
        d.Objects.Add(new FsObject { Path = @"C:\Lab\HR\Exit interviews, 2026 (draft).docx", ParentPath = @"C:\Lab\HR", SetHash = d.Objects[0].SetHash });
        d.Reindex();
        var r = Redactor.For(d);
        var evidence = new { Title = @"Sarah is granted access to C:\Lab\HR\Exit interviews, 2026 (draft).docx as an individual", Evidence = new Dictionary<string, string> { [@"WIN-LAB-01\John"] = "member" } };
        var sent = r.Redact(System.Text.Json.JsonSerializer.SerializeToNode(evidence, Json.Pretty))!.ToJsonString(Json.Pretty);
        foreach (var secret in new[] { "Sarah", "John", "interviews", "draft", "HR", "WIN-LAB" }) Assert.False(sent.Contains(secret), $"“{secret}” left the machine: {sent}");
        Assert.Contains("as an individual", sent);
        Assert.Equal(evidence.Title, r.Restore(System.Text.Json.Nodes.JsonNode.Parse(sent)!["title"]!.GetValue<string>()));
    }

    [Test]
    public static void Off_by_default()
    {
        var e = new Explainer(new AiOptions());
        Assert.Throws<InvalidOperationException>(() => e.ExplainAsync("x", new { }, new Redactor()).GetAwaiter().GetResult());
    }
}
