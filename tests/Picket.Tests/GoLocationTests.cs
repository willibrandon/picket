using Picket.Report;
using System.Runtime.CompilerServices;

namespace Picket.Tests;

/// <summary>
/// Tests the Go 1.24 <c>time.Location</c> port against values captured from Go 1.24.11.
/// </summary>
[TestClass]
public sealed class GoLocationTests
{
    /// <summary>
    /// Verifies TZif footer rules (POSIX TZ strings) resolve as Go's <c>tzset</c> does, including invalid rules.
    /// </summary>
    /// <param name="footer">The footer.</param>
    /// <param name="expected">Go's formatted times at five instants in 2024 and 2100.</param>
    [TestMethod]
    [DataRow("EST5EDT,M3.2.0,M11.1.0", "2023-12-31 19:00:00 EST -05:00:00|2024-06-30 20:00:00 EDT -04:00:00|2024-03-10 03:00:00 EDT -04:00:00|2024-11-03 01:00:00 EST -05:00:00|2099-12-31 19:00:00 EST -05:00:00")]
    [DataRow("EST5EDT", "2023-12-31 19:00:00 EST -05:00:00|2024-06-30 20:00:00 EDT -04:00:00|2024-03-10 03:00:00 EDT -04:00:00|2024-11-03 01:00:00 EST -05:00:00|2099-12-31 19:00:00 EST -05:00:00")]
    [DataRow("<+0330>-3:30", "2024-01-01 03:30:00 +0330 +03:30:00|2024-07-01 03:30:00 +0330 +03:30:00|2024-03-10 10:30:00 +0330 +03:30:00|2024-11-03 09:30:00 +0330 +03:30:00|2100-01-01 03:30:00 +0330 +03:30:00")]
    [DataRow("AEST-10AEDT,M10.1.0,M4.1.0/3", "2024-01-01 11:00:00 AEDT +11:00:00|2024-07-01 10:00:00 AEST +10:00:00|2024-03-10 18:00:00 AEDT +11:00:00|2024-11-03 17:00:00 AEDT +11:00:00|2100-01-01 11:00:00 AEDT +11:00:00")]
    [DataRow("IST-1GMT0,M10.5.0,M3.5.0/1", "2024-01-01 00:00:00 GMT +00:00:00|2024-07-01 01:00:00 IST +01:00:00|2024-03-10 07:00:00 GMT +00:00:00|2024-11-03 06:00:00 GMT +00:00:00|2100-01-01 00:00:00 GMT +00:00:00")]
    [DataRow("<-03>3<-02>,M3.5.0/-2,M10.5.0/-1", "2023-12-31 21:00:00 -03 -03:00:00|2024-06-30 22:00:00 -02 -02:00:00|2024-03-10 04:00:00 -03 -03:00:00|2024-11-03 03:00:00 -03 -03:00:00|2099-12-31 21:00:00 -03 -03:00:00")]
    [DataRow("XXX3YYY,J60,J300", "2023-12-31 21:00:00 XXX -03:00:00|2024-06-30 22:00:00 YYY -02:00:00|2024-03-10 05:00:00 YYY -02:00:00|2024-11-03 03:00:00 XXX -03:00:00|2099-12-31 21:00:00 XXX -03:00:00")]
    [DataRow("XXX3YYY,59,60", "2023-12-31 21:00:00 XXX -03:00:00|2024-06-30 21:00:00 XXX -03:00:00|2024-03-10 04:00:00 XXX -03:00:00|2024-11-03 03:00:00 XXX -03:00:00|2099-12-31 21:00:00 XXX -03:00:00")]
    [DataRow("ABC-5:30:15DEF-6:45,M3.2.0/2:30:45,M11.1.0/1:15", "2024-01-01 05:30:15 ABC +05:30:15|2024-07-01 06:45:00 DEF +06:45:00|2024-03-10 13:45:00 DEF +06:45:00|2024-11-03 11:30:15 ABC +05:30:15|2100-01-01 05:30:15 ABC +05:30:15")]
    [DataRow("ABC5DEF,M13.1.0,M1.1.0", "2023-12-31 19:00:00 LMT -05:00:00|2024-06-30 19:00:00 LMT -05:00:00|2024-03-10 02:00:00 LMT -05:00:00|2024-11-03 01:00:00 LMT -05:00:00|2099-12-31 19:00:00 LMT -05:00:00")]
    [DataRow("AB5", "2023-12-31 19:00:00 LMT -05:00:00|2024-06-30 19:00:00 LMT -05:00:00|2024-03-10 02:00:00 LMT -05:00:00|2024-11-03 01:00:00 LMT -05:00:00|2099-12-31 19:00:00 LMT -05:00:00")]
    [DataRow("ABC5DEF,M3.2.0", "2023-12-31 19:00:00 LMT -05:00:00|2024-06-30 19:00:00 LMT -05:00:00|2024-03-10 02:00:00 LMT -05:00:00|2024-11-03 01:00:00 LMT -05:00:00|2099-12-31 19:00:00 LMT -05:00:00")]
    public void FooterRulesMatchGo(string footer, string expected)
    {
        Assert.IsTrue(GoLocation.TryLoadFromTZData("Test/Zone"u8, GoTimeTestZones.FooterOnly(footer), out GoLocation? location, out byte[]? error), GoTimeTestZones.Text(error));
        var parts = new List<string>();
        foreach (long sec in s_footerInstants)
        {
            parts.Add(GoTimeTestZones.Text(GoTime.Unix(sec, 0).In(location!).Format("2006-01-02 15:04:05 MST -07:00:00"u8)));
        }

        Assert.AreEqual(expected, string.Join("|", parts));
    }

    /// <summary>
    /// Verifies <c>LoadLocation</c> rejects names Go rejects, with Go's error text.
    /// </summary>
    /// <param name="name">The name.</param>
    /// <param name="expected">Go's error.</param>
    [TestMethod]
    [DataRow("../x", "time: invalid location name")]
    [DataRow("a/../b", "time: invalid location name")]
    [DataRow("x..y", "time: invalid location name")]
    [DataRow("/etc/localtime", "time: invalid location name")]
    [DataRow("\\x", "time: invalid location name")]
    [DataRow("Mars/Base", "unknown time zone Mars/Base")]
    [DataRow("utc", "unknown time zone utc")]
    public void LoadLocationErrorsMatchGo(string name, string expected)
    {
        // Go opens the zone file by name, so on a case-insensitive file system, such as macOS's default, "utc" reads the
        // UTC file and loads.
        if (!OperatingSystem.IsWindows() && !name.Contains('/', StringComparison.Ordinal) && File.Exists(Path.Combine("/usr/share/zoneinfo", name)))
        {
            Assert.IsTrue(GoLocation.TryLoad(GoTimeTestZones.Utf8(name), out GoLocation? loaded, out _));
            Assert.AreEqual(name, GoTimeTestZones.Text(loaded!.String()));
            return;
        }

        Assert.IsFalse(GoLocation.TryLoad(GoTimeTestZones.Utf8(name), out GoLocation? location, out byte[]? error));

        Assert.IsNull(location);
        Assert.AreEqual(expected, GoTimeTestZones.Text(error));
    }

    /// <summary>
    /// Verifies the names Go maps to built-in locations.
    /// </summary>
    [TestMethod]
    public void LoadLocationReturnsBuiltInLocations()
    {
        Assert.IsTrue(GoLocation.TryLoad([], out GoLocation? empty, out _));
        Assert.AreSame(GoLocation.Utc, empty);
        Assert.IsTrue(GoLocation.TryLoad("UTC"u8, out GoLocation? utc, out _));
        Assert.AreSame(GoLocation.Utc, utc);
        Assert.IsTrue(GoLocation.TryLoad("Local"u8, out GoLocation? local, out _));
        Assert.AreSame(GoLocation.Local, local);
        Assert.AreEqual("UTC", GoTimeTestZones.Text(GoLocation.Utc.String()));
    }

    /// <summary>
    /// Verifies malformed TZif data fails with Go's error.
    /// </summary>
    [TestMethod]
    public void MalformedTZDataFails()
    {
        Assert.IsFalse(GoLocation.TryLoadFromTZData("Bad"u8, "TZif2 not really"u8, out _, out byte[]? error));

        Assert.AreEqual("malformed time zone information", GoTimeTestZones.Text(error));
    }

    /// <summary>
    /// Verifies Go caches unnamed whole-hour fixed zones, which makes their times compare equal with <c>==</c>.
    /// </summary>
    [TestMethod]
    public void UnnamedHourFixedZonesAreShared()
    {
        Assert.AreSame(GoLocation.FixedZone([], 3600), GoLocation.FixedZone([], 3600));
        Assert.AreSame(GoLocation.FixedZone([], -12 * 3600), GoLocation.FixedZone([], -12 * 3600));
        Assert.AreNotSame(GoLocation.FixedZone([], 15 * 3600), GoLocation.FixedZone([], 15 * 3600));
        Assert.AreNotSame(GoLocation.FixedZone([], 1800), GoLocation.FixedZone([], 1800));
        Assert.AreNotSame(GoLocation.FixedZone("A"u8, 3600), GoLocation.FixedZone("A"u8, 3600));
        Assert.AreEqual("-0130", GoTimeTestZones.Text(GoTime.Unix(0, 0).In(GoLocation.FixedZone([], -5400)).Format("MST"u8)));
    }

    /// <summary>
    /// Verifies zone bounds around a footer-rule DST transition.
    /// </summary>
    [TestMethod]
    public void ZoneBoundsMatchGo()
    {
        GoTime t = GoTime.Unix(1720000000, 0).In(GoTimeTestZones.Get("ny"));
        (GoTime start, GoTime end) = t.ZoneBounds();

        Assert.AreEqual("2024-03-10 03:00:00 -0400 EDT", GoTimeTestZones.Text(start.String()));
        Assert.AreEqual("2024-11-03 01:00:00 -0500 EST", GoTimeTestZones.Text(end.String()));
        Assert.IsTrue(t.IsDST());
    }

    /// <summary>
    /// Verifies Unix <c>TZ</c> handling for the local location, using the test hook that builds a fresh location.
    /// </summary>
    /// <param name="tz">The <c>TZ</c> value.</param>
    /// <param name="expectedName">Go's <c>Local.String()</c>.</param>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    [DataRow("", "UTC")]
    [DataRow(":", "UTC")]
    [DataRow("UTC", "UTC")]
    [DataRow("Bogus/Zone", "UTC")]
    [DataRow("/nonexistent/zone", "UTC")]
    public void UnixLocalFallsBackToUtc(string tz, string expectedName)
    {
        GoLocation local = GoLocation.CreateUnixLocal(tz);

        Assert.AreEqual(expectedName, GoTimeTestZones.Text(local.String()));
        Assert.AreEqual("1970-01-01 00:00:00 +0000 UTC", GoTimeTestZones.Text(GoTime.Unix(0, 0).In(local).String()));
    }

    /// <summary>
    /// Verifies Unix <c>TZ</c> names and paths load from the system zoneinfo directory and keep Go's location name.
    /// </summary>
    /// <param name="tz">The <c>TZ</c> value.</param>
    /// <param name="expectedName">Go's <c>Local.String()</c>.</param>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    [DataRow("Asia/Kolkata", "Asia/Kolkata")]
    [DataRow(":Asia/Kolkata", "Asia/Kolkata")]
    [DataRow("/usr/share/zoneinfo/Asia/Kolkata", "/usr/share/zoneinfo/Asia/Kolkata")]
    [DataRow(":/usr/share/zoneinfo/Asia/Kolkata", "/usr/share/zoneinfo/Asia/Kolkata")]
    public void UnixLocalLoadsSystemZones(string tz, string expectedName)
    {
        if (!File.Exists("/usr/share/zoneinfo/Asia/Kolkata"))
        {
            Assert.Inconclusive("System tzdata is not installed.");
        }

        GoLocation local = GoLocation.CreateUnixLocal(tz);

        Assert.AreEqual(expectedName, GoTimeTestZones.Text(local.String()));
        Assert.AreEqual("2023-11-15 03:43:20 +0530 IST", GoTimeTestZones.Text(GoTime.Unix(1700000000, 0).In(local).String()));
    }

    /// <summary>
    /// Verifies historical zones from a real TZif file, including local mean time with a seconds offset.
    /// </summary>
    [TestMethod]
    public void HistoricalZonesMatchGo()
    {
        GoLocation kolkata = GoTimeTestZones.Get("kolkata");

        Assert.AreEqual("1852-10-02 04:06:48 +0553 LMT", GoTimeTestZones.Text(GoTime.Unix(-3700000000, 0).In(kolkata).String()));
        Assert.AreEqual("1855-12-03 13:53:20 +0553 HMT", GoTimeTestZones.Text(GoTime.Unix(-3600000000, 0).In(kolkata).String()));
        Assert.AreEqual("1942-09-01 06:30:00 +0630 +0630", GoTimeTestZones.Text(GoTime.Date(1942, 9, 1, 0, 0, 0, 0, GoLocation.Utc).In(kolkata).String()));
        Assert.IsTrue(kolkata.TryLookupName("IST"u8, 1700000000, out int offset));
        Assert.AreEqual(19800, offset);
        Assert.IsFalse(kolkata.TryLookupName("PST"u8, 1700000000, out _));
    }

    private static readonly long[] s_footerInstants = [1704067200, 1719792000, 1710054000, 1730613600, 4102444800];

    /// <summary>
    /// Verifies that a template's <c>*time.Location</c> value is the same pointer for the same location but does not
    /// keep the location alive, so templates that create a zone on every call do not grow memory without bound.
    /// </summary>
    [TestMethod]
    public void LocationPointerDoesNotKeepLocationAlive()
    {
        WeakReference location = CreateLocationPointer();

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        Assert.IsFalse(location.IsAlive);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference CreateLocationPointer()
    {
        GoLocation location = GoLocation.FixedZone("IST"u8, (5 * 60 * 60) + (30 * 60));
        GoValue first = SprigTimeType.LocationPointer(location);
        GoValue second = SprigTimeType.LocationPointer(location);
        Assert.AreSame(first.Pointer, second.Pointer);
        return new WeakReference(location);
    }
}
