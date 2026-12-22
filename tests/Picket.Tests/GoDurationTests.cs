using Picket.Engine;
using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests the Go 1.24 <c>time.Duration</c> port against values captured from Go 1.24.11.
/// </summary>
[TestClass]
public sealed class GoDurationTests
{
    /// <summary>
    /// Verifies <c>ParseDuration</c> values and error text match Go.
    /// </summary>
    /// <param name="value">The input.</param>
    /// <param name="expected"><c>ok|</c> and the nanoseconds, or <c>err|</c> and Go's error.</param>
    [TestMethod]
    [DataRow("0", "ok|0")]
    [DataRow("-0", "ok|0")]
    [DataRow("+0", "ok|0")]
    [DataRow("", "err|time: invalid duration \"\"")]
    [DataRow("+", "err|time: invalid duration \"+\"")]
    [DataRow("1", "err|time: missing unit in duration \"1\"")]
    [DataRow("1s", "ok|1000000000")]
    [DataRow("1.5h", "ok|5400000000000")]
    [DataRow("-1.5h", "ok|-5400000000000")]
    [DataRow(".5s", "ok|500000000")]
    [DataRow("5.s", "ok|5000000000")]
    [DataRow(".s", "err|time: invalid duration \".s\"")]
    [DataRow("1h2m3s4ms5us6ns", "ok|3723004005006")]
    [DataRow("1\u00B5s", "ok|1000")]
    [DataRow("1\u03BCs", "ok|1000")]
    [DataRow("1q", "err|time: unknown unit \"q\" in duration \"1q\"")]
    [DataRow("1h1", "err|time: missing unit in duration \"1h1\"")]
    [DataRow("h", "err|time: invalid duration \"h\"")]
    [DataRow("9223372036854775807ns", "ok|9223372036854775807")]
    [DataRow("9223372036854775808ns", "err|time: invalid duration \"9223372036854775808ns\"")]
    [DataRow("-9223372036854775808ns", "ok|-9223372036854775808")]
    [DataRow("2562047h47m16.854775807s", "ok|9223372036854775807")]
    [DataRow("2562047h47m16.854775808s", "err|time: invalid duration \"2562047h47m16.854775808s\"")]
    [DataRow("0.0000000001s", "ok|0")]
    [DataRow("1 s", "err|time: unknown unit \" s\" in duration \"1 s\"")]
    [DataRow("1d", "err|time: unknown unit \"d\" in duration \"1d\"")]
    [DataRow("--1s", "err|time: invalid duration \"--1s\"")]
    [DataRow("100000000000000000000ns", "err|time: invalid duration \"100000000000000000000ns\"")]
    [DataRow("1.1.1s", "err|time: missing unit in duration \"1.1.1s\"")]
    public void ParseDurationMatchesGo(string value, string expected)
    {
        bool ok = GoDuration.TryParse(GoTimeTestZones.Utf8(value), out long d, out byte[]? error);

        Assert.AreEqual(expected, ok ? "ok|" + d.ToString(System.Globalization.CultureInfo.InvariantCulture) : "err|" + GoTimeTestZones.Text(error));
    }

    /// <summary>
    /// Verifies a unit with an invalid UTF-8 byte is quoted with a hex escape, as Go does.
    /// </summary>
    [TestMethod]
    public void ParseDurationQuotesInvalidBytes()
    {
        Assert.IsFalse(GoDuration.TryParse([(byte)'1', 0xFF, (byte)'s'], out _, out byte[]? error));

        Assert.AreEqual("time: unknown unit \"\\xffs\" in duration \"1\\xffs\"", GoTimeTestZones.Text(error));
    }

    /// <summary>
    /// Verifies <c>String</c> and the unit accessors match Go, including the extremes.
    /// </summary>
    /// <param name="d">The duration.</param>
    /// <param name="expected">Go's <c>String</c>.</param>
    /// <param name="hours">Go's <c>Hours</c> printed shortest.</param>
    /// <param name="minutes">Go's <c>Minutes</c> printed shortest.</param>
    /// <param name="seconds">Go's <c>Seconds</c> printed shortest.</param>
    /// <param name="milliseconds">Go's <c>Milliseconds</c>.</param>
    /// <param name="microseconds">Go's <c>Microseconds</c>.</param>
    /// <param name="abs">Go's <c>Abs</c>.</param>
    [TestMethod]
    [DataRow(0L, "0s", "0", "0", "0", 0L, 0L, 0L)]
    [DataRow(1L, "1ns", "2.777777777777778e-13", "1.6666666666666667e-11", "1e-09", 0L, 0L, 1L)]
    [DataRow(-1L, "-1ns", "-2.777777777777778e-13", "-1.6666666666666667e-11", "-1e-09", 0L, 0L, 1L)]
    [DataRow(999L, "999ns", "2.775e-10", "1.665e-08", "9.99e-07", 0L, 0L, 999L)]
    [DataRow(1000L, "1\u00B5s", "2.7777777777777777e-10", "1.6666666666666667e-08", "1e-06", 0L, 1L, 1000L)]
    [DataRow(1500L, "1.5\u00B5s", "4.166666666666667e-10", "2.5e-08", "1.5e-06", 0L, 1L, 1500L)]
    [DataRow(999999L, "999.999\u00B5s", "2.777775e-07", "1.666665e-05", "0.000999999", 0L, 999L, 999999L)]
    [DataRow(1000000L, "1ms", "2.7777777777777776e-07", "1.6666666666666667e-05", "0.001", 1L, 1000L, 1000000L)]
    [DataRow(1500000L, "1.5ms", "4.1666666666666667e-07", "2.5e-05", "0.0015", 1L, 1500L, 1500000L)]
    [DataRow(999999999L, "999.999999ms", "0.0002777777775", "0.01666666665", "0.999999999", 999L, 999999L, 999999999L)]
    [DataRow(1000000000L, "1s", "0.0002777777777777778", "0.016666666666666666", "1", 1000L, 1000000L, 1000000000L)]
    [DataRow(1000000001L, "1.000000001s", "0.0002777777780555556", "0.016666666683333334", "1.000000001", 1000L, 1000000L, 1000000001L)]
    [DataRow(59999999999L, "59.999999999s", "0.01666666666638889", "0.9999999999833333", "59.999999999", 59999L, 59999999L, 59999999999L)]
    [DataRow(60000000000L, "1m0s", "0.016666666666666666", "1", "60", 60000L, 60000000L, 60000000000L)]
    [DataRow(90000000000L, "1m30s", "0.025", "1.5", "90", 90000L, 90000000L, 90000000000L)]
    [DataRow(3600000000000L, "1h0m0s", "1", "60", "3600", 3600000L, 3600000000L, 3600000000000L)]
    [DataRow(5400500000000L, "1h30m0.5s", "1.500138888888889", "90.00833333333334", "5400.5", 5400500L, 5400500000L, 5400500000000L)]
    [DataRow(86400000000000L, "24h0m0s", "24", "1440", "86400", 86400000L, 86400000000L, 86400000000000L)]
    [DataRow(9223372036854775807L, "2562047h47m16.854775807s", "2.5620477880152157e+06", "1.5372286728091294e+08", "9.223372036854776e+09", 9223372036854L, 9223372036854775L, 9223372036854775807L)]
    [DataRow(-9223372036854775808L, "-2562047h47m16.854775808s", "-2.5620477880152157e+06", "-1.5372286728091294e+08", "-9.223372036854776e+09", -9223372036854L, -9223372036854775L, 9223372036854775807L)]
    [DataRow(-9223372036854775807L, "-2562047h47m16.854775807s", "-2.5620477880152157e+06", "-1.5372286728091294e+08", "-9.223372036854776e+09", -9223372036854L, -9223372036854775L, 9223372036854775807L)]
    public void StringAndAccessorsMatchGo(long d, string expected, string hours, string minutes, string seconds, long milliseconds, long microseconds, long abs)
    {
        Assert.AreEqual(expected, GoTimeTestZones.Text(GoDuration.String(d)));
        Assert.AreEqual(hours, GoStrconv.FormatFloat(GoDuration.Hours(d), 'g', -1, 64));
        Assert.AreEqual(minutes, GoStrconv.FormatFloat(GoDuration.Minutes(d), 'g', -1, 64));
        Assert.AreEqual(seconds, GoStrconv.FormatFloat(GoDuration.Seconds(d), 'g', -1, 64));
        Assert.AreEqual(milliseconds, GoDuration.Milliseconds(d));
        Assert.AreEqual(microseconds, GoDuration.Microseconds(d));
        Assert.AreEqual(d, GoDuration.Nanoseconds(d));
        Assert.AreEqual(abs, GoDuration.Abs(d));
    }

    /// <summary>
    /// Verifies <c>Round</c> and <c>Truncate</c> match Go, including saturation and non-positive multiples.
    /// </summary>
    /// <param name="d">The duration.</param>
    /// <param name="m">The multiple.</param>
    /// <param name="rounded">Go's <c>Round</c>.</param>
    /// <param name="truncated">Go's <c>Truncate</c>.</param>
    [TestMethod]
    [DataRow(1500L, 1000L, 2000L, 1000L)]
    [DataRow(-1500L, 1000L, -2000L, -1000L)]
    [DataRow(1499L, 1000L, 1000L, 1000L)]
    [DataRow(-1499L, 1000L, -1000L, -1000L)]
    [DataRow(9223372036854775807L, 1000000000L, 9223372036854775807L, 9223372036000000000L)]
    [DataRow(-9223372036854775808L, 1000000000L, -9223372036854775808L, -9223372036000000000L)]
    [DataRow(1234567L, 0L, 1234567L, 1234567L)]
    [DataRow(1234567L, -5L, 1234567L, 1234567L)]
    [DataRow(90000000000L, 60000000000L, 120000000000L, 60000000000L)]
    [DataRow(-90000000000L, 60000000000L, -120000000000L, -60000000000L)]
    [DataRow(7L, 3L, 6L, 6L)]
    [DataRow(-7L, 3L, -6L, -6L)]
    public void RoundAndTruncateMatchGo(long d, long m, long rounded, long truncated)
    {
        Assert.AreEqual(rounded, GoDuration.Round(d, m));
        Assert.AreEqual(truncated, GoDuration.Truncate(d, m));
    }

    /// <summary>
    /// Verifies the string of every parsed duration round-trips through <c>ParseDuration</c>.
    /// </summary>
    /// <param name="d">The duration.</param>
    [TestMethod]
    [DataRow(1L)]
    [DataRow(-1500L)]
    [DataRow(90_000_000_001L)]
    [DataRow(long.MaxValue)]
    [DataRow(long.MinValue)]
    public void StringRoundTripsThroughParse(long d)
    {
        Assert.IsTrue(GoDuration.TryParse(GoDuration.String(d), out long parsed, out _));

        Assert.AreEqual(d, parsed);
    }
}
