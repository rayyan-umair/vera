using System.Runtime.InteropServices;
using Vera.Collect.Windows;

namespace Vera.Tests;

/// <summary>
/// The Windows structs must match the native layout byte for byte, or every field after a mistake is read from the wrong
/// place (a shifted WIN32_FIND_DATA turned "." into "" and walked a folder into itself forever). Layout is the same on
/// every OS, so these run on Linux too.
/// </summary>
public static class InteropLayoutTests
{
    [Test]
    public static void Win32_find_data_matches_the_native_layout()
    {
        var t = typeof(Win32.WIN32_FIND_DATA);
        Assert.Equal(4, (int)Marshal.OffsetOf(t, nameof(Win32.WIN32_FIND_DATA.ftCreationTime)), "ftCreationTime");
        Assert.Equal(20, (int)Marshal.OffsetOf(t, nameof(Win32.WIN32_FIND_DATA.ftLastWriteTime)), "ftLastWriteTime");
        Assert.Equal(28, (int)Marshal.OffsetOf(t, nameof(Win32.WIN32_FIND_DATA.nFileSizeHigh)), "nFileSizeHigh");
        Assert.Equal(44, (int)Marshal.OffsetOf(t, nameof(Win32.WIN32_FIND_DATA.cFileName)), "cFileName");
        Assert.Equal(592, Marshal.SizeOf(t), "sizeof(WIN32_FIND_DATAW)");
    }

    [Test]
    public static void Token_privileges_matches_the_native_layout()
    {
        var t = typeof(Win32.TOKEN_PRIVILEGES);
        Assert.Equal(4, (int)Marshal.OffsetOf(t, nameof(Win32.TOKEN_PRIVILEGES.Luid)), "Luid");
        Assert.Equal(12, (int)Marshal.OffsetOf(t, nameof(Win32.TOKEN_PRIVILEGES.Attributes)), "Attributes");
        Assert.Equal(16, Marshal.SizeOf(t), "sizeof(TOKEN_PRIVILEGES)");
    }

    [Test]
    public static void Find_stream_data_matches_the_native_layout()
    {
        var t = typeof(Win32.WIN32_FIND_STREAM_DATA);
        Assert.Equal(8, (int)Marshal.OffsetOf(t, nameof(Win32.WIN32_FIND_STREAM_DATA.cStreamName)), "cStreamName");
        Assert.Equal(600, Marshal.SizeOf(t), "sizeof(WIN32_FIND_STREAM_DATA)");
    }
}

public static class BackupListingTests
{
    // Builds FILE_FULL_DIR_INFO records as Windows does: fixed part of 68 bytes, the name, padding to 8 bytes.
    private static byte[] Records(params (string name, uint attrs, long size, long write, long create)[] items)
    {
        var ms = new MemoryStream();
        for (var i = 0; i < items.Length; i++)
        {
            var (name, attrs, size, write, create) = items[i];
            var nameBytes = System.Text.Encoding.Unicode.GetBytes(name);
            var len = 68 + nameBytes.Length;
            var padded = (len + 7) / 8 * 8;
            var rec = new byte[padded];
            BitConverter.GetBytes(i == items.Length - 1 ? 0 : padded).CopyTo(rec, 0);
            BitConverter.GetBytes(create).CopyTo(rec, 8);
            BitConverter.GetBytes(write).CopyTo(rec, 24);
            BitConverter.GetBytes(size).CopyTo(rec, 40);
            BitConverter.GetBytes(attrs).CopyTo(rec, 56);
            BitConverter.GetBytes(nameBytes.Length).CopyTo(rec, 60);
            nameBytes.CopyTo(rec, 68);
            ms.Write(rec);
        }
        var buf = new byte[64 * 1024];
        ms.ToArray().CopyTo(buf, 0);
        buf[^1] = 0xFF;   // stale bytes after the last record must be ignored
        return buf;
    }

    [Test]
    public static void Full_dir_info_records_are_read_at_their_documented_offsets()
    {
        var buf = Records((".", 0x10, 0, 1, 1), ("..", 0x10, 0, 1, 1), ("secret.xlsx", 0x20, 182044, 133_800_000_000_000_000, 133_700_000_000_000_000), ("Archive", 0x10, 0, 5, 6));
        var got = Win32.ParseFullDirInfo(buf, buf.Length).ToList();
        Assert.Equal(4, got.Count, "all four records, nothing from the stale tail");
        Assert.Equal("secret.xlsx", got[2].Name);
        Assert.Equal(182044L, got[2].Size);
        Assert.Equal(0x20u, got[2].Attrs);
        Assert.Equal(133_800_000_000_000_000L, got[2].FtWrite);
        Assert.Equal(133_700_000_000_000_000L, got[2].FtCreate);
        Assert.Equal("Archive", got[3].Name);
    }
}
