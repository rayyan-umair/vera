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
