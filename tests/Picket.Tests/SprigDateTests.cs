using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests the Sprig v3.3.0 date functions against values captured from Go 1.24.11.
/// </summary>
[TestClass]
public sealed class SprigDateTests
{
    /// <summary>
    /// Verifies <c>dateInZone</c> formats in the zone and falls back to UTC when the zone does not load.
    /// </summary>
    /// <param name="layout">The layout.</param>
    /// <param name="zone">The zone name.</param>
    /// <param name="expected">Sprig's output for Unix second 1700000000.</param>
    [TestMethod]
    [DataRow("2006-01-02 15:04:05 MST", "UTC", "2023-11-14 22:13:20 UTC")]
    [DataRow("2006-01-02 15:04:05 MST", "", "2023-11-14 22:13:20 UTC")]
    [DataRow("2006-01-02 15:04:05 MST", "Mars/Base", "2023-11-14 22:13:20 UTC")]
    [DataRow("2006-01-02 15:04:05 MST", "../x", "2023-11-14 22:13:20 UTC")]
    [DataRow("2006-01-02T15:04:05Z07:00", "UTC", "2023-11-14T22:13:20Z")]
    public void DateInZoneMatchesSprig(string layout, string zone, string expected)
    {
        byte[] layoutBytes = GoTimeTestZones.Utf8(layout);
        byte[] zoneBytes = GoTimeTestZones.Utf8(zone);

        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.DateInZone(layoutBytes, 1700000000, zoneBytes)));
        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.DateInZone(layoutBytes, GoTime.Unix(1700000000, 0), zoneBytes)));
    }

    /// <summary>
    /// Verifies <c>htmlDateInZone</c> uses Go's date-only layout.
    /// </summary>
    [TestMethod]
    public void HtmlDateInZoneMatchesSprig()
    {
        Assert.AreEqual("2023-11-14", GoTimeTestZones.Text(SprigDate.HtmlDateInZone(GoTime.Unix(1700000000, 0), "UTC"u8)));
    }

    /// <summary>
    /// Verifies <c>duration</c> on a string parses it as Go's <c>strconv.ParseInt</c> does and uses the clamped value.
    /// </summary>
    /// <param name="seconds">The template string.</param>
    /// <param name="expected">Sprig's output.</param>
    [TestMethod]
    [DataRow("0", "0s")]
    [DataRow("61", "1m1s")]
    [DataRow("3600", "1h0m0s")]
    [DataRow("-90", "-1m30s")]
    [DataRow("x", "0s")]
    [DataRow("", "0s")]
    [DataRow("99999999999999999999", "-1s")]
    [DataRow("-99999999999999999999", "0s")]
    [DataRow("1.5", "0s")]
    [DataRow("+5", "5s")]
    [DataRow("9223372036854775807", "-1s")]
    public void DurationOfStringMatchesSprig(string seconds, string expected)
    {
        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.Duration(GoTimeTestZones.Utf8(seconds))));
    }

    /// <summary>
    /// Verifies <c>duration</c> on an <c>int64</c> multiplies by a second with Go's wrapping.
    /// </summary>
    /// <param name="seconds">The seconds.</param>
    /// <param name="expected">Sprig's output.</param>
    [TestMethod]
    [DataRow(61L, "1m1s")]
    [DataRow(9223372037L, "-2562047h47m16.709551616s")]
    [DataRow(-90L, "-1m30s")]
    public void DurationOfInt64MatchesSprig(long seconds, string expected)
    {
        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.Duration(seconds)));
    }

    /// <summary>
    /// Verifies <c>durationRound</c> on strings, including its strict greater-than thresholds and parse failures.
    /// </summary>
    /// <param name="duration">The duration string.</param>
    /// <param name="expected">Sprig's output.</param>
    [TestMethod]
    [DataRow("1h", "60m")]
    [DataRow("25h", "1d")]
    [DataRow("721h", "1mo")]
    [DataRow("8761h", "1y")]
    [DataRow("-8761h", "1y")]
    [DataRow("59s", "59s")]
    [DataRow("61s", "1m")]
    [DataRow("1s", "0s")]
    [DataRow("60s", "60s")]
    [DataRow("24h", "24h")]
    [DataRow("720h", "30d")]
    [DataRow("8760h", "12mo")]
    [DataRow("x", "0s")]
    [DataRow("1ns", "0s")]
    public void DurationRoundOfStringMatchesSprig(string duration, string expected)
    {
        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.DurationRound(GoTimeTestZones.Utf8(duration))));
    }

    /// <summary>
    /// Verifies <c>durationRound</c> on <c>int64</c> nanoseconds, including the minimum value Sprig negates.
    /// </summary>
    /// <param name="duration">The nanoseconds.</param>
    /// <param name="expected">Sprig's output.</param>
    [TestMethod]
    [DataRow(0L, "0s")]
    [DataRow(61000000000L, "1m")]
    [DataRow(-9223372036854775808L, "292y")]
    [DataRow(9223372036854775807L, "292y")]
    public void DurationRoundOfInt64MatchesSprig(long duration, string expected)
    {
        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.DurationRound(duration)));
    }

    /// <summary>
    /// Verifies <c>durationRound</c> on a time measures the time since it.
    /// </summary>
    [TestMethod]
    public void DurationRoundOfTimeUsesSince()
    {
        GoTime past = GoTime.Now().Add(-400 * 24 * GoDuration.Hour);

        Assert.AreEqual("1y", GoTimeTestZones.Text(SprigDate.DurationRound(past)));
    }

    /// <summary>
    /// Verifies <c>dateModify</c> returns the input on error while <c>mustDateModify</c> returns the zero time and Go's error.
    /// </summary>
    /// <param name="duration">The duration string.</param>
    /// <param name="expected">Go's <c>String</c> of the <c>dateModify</c> result.</param>
    /// <param name="expectedMust">Go's <c>String</c> of the <c>mustDateModify</c> result and its error.</param>
    [TestMethod]
    [DataRow("1h", "2023-11-14 23:13:20 +0000 UTC", "2023-11-14 23:13:20 +0000 UTC|<nil>")]
    [DataRow("-1.5h", "2023-11-14 20:43:20 +0000 UTC", "2023-11-14 20:43:20 +0000 UTC|<nil>")]
    [DataRow("x", "2023-11-14 22:13:20 +0000 UTC", "0001-01-01 00:00:00 +0000 UTC|time: invalid duration \"x\"")]
    [DataRow("1q", "2023-11-14 22:13:20 +0000 UTC", "0001-01-01 00:00:00 +0000 UTC|time: unknown unit \"q\" in duration \"1q\"")]
    public void DateModifyMatchesSprig(string duration, string expected, string expectedMust)
    {
        GoTime time = GoTime.Unix(1700000000, 0).UTC();
        byte[] durationBytes = GoTimeTestZones.Utf8(duration);

        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.DateModify(durationBytes, time).String()));
        bool ok = SprigDate.TryMustDateModify(durationBytes, time, out GoTime result, out byte[]? error);
        Assert.AreEqual(expectedMust, GoTimeTestZones.Text(result.String()) + "|" + (ok ? "<nil>" : GoTimeTestZones.Text(error)));
    }

    /// <summary>
    /// Verifies <c>toDate</c> and <c>mustToDate</c>, which parse in the local location, on inputs that name their zone.
    /// </summary>
    /// <param name="layout">The layout.</param>
    /// <param name="value">The value.</param>
    /// <param name="expected">Go's <c>String</c> of the <c>toDate</c> result.</param>
    /// <param name="expectedMust">Go's <c>String</c> of the <c>mustToDate</c> result and its error.</param>
    [TestMethod]
    [DataRow("2006-01-02T15:04:05Z07:00", "2024-07-04T12:00:00Z", "2024-07-04 12:00:00 +0000 UTC", "2024-07-04 12:00:00 +0000 UTC|<nil>")]
    [DataRow("2006-01-02 MST", "2024-07-04 UTC", "2024-07-04 00:00:00 +0000 UTC", "2024-07-04 00:00:00 +0000 UTC|<nil>")]
    [DataRow("2006-01-02", "x", "0001-01-01 00:00:00 +0000 UTC", "0001-01-01 00:00:00 +0000 UTC|parsing time \"x\" as \"2006-01-02\": cannot parse \"x\" as \"2006\"")]
    public void ToDateMatchesSprig(string layout, string value, string expected, string expectedMust)
    {
        byte[] layoutBytes = GoTimeTestZones.Utf8(layout);
        byte[] valueBytes = GoTimeTestZones.Utf8(value);

        Assert.AreEqual(expected, GoTimeTestZones.Text(SprigDate.ToDate(layoutBytes, valueBytes).String()));
        bool ok = SprigDate.TryMustToDate(layoutBytes, valueBytes, out GoTime result, out byte[]? error);
        Assert.AreEqual(expectedMust, GoTimeTestZones.Text(result.String()) + "|" + (ok ? "<nil>" : GoTimeTestZones.Text(error)));
    }

    /// <summary>
    /// Verifies <c>unixEpoch</c> prints whole Unix seconds.
    /// </summary>
    [TestMethod]
    public void UnixEpochMatchesSprig()
    {
        Assert.AreEqual("1700000000", GoTimeTestZones.Text(SprigDate.UnixEpoch(GoTime.Unix(1700000000, 999_999_999))));
        Assert.AreEqual("-1", GoTimeTestZones.Text(SprigDate.UnixEpoch(GoTime.Unix(0, -1))));
    }

    /// <summary>
    /// Verifies <c>ago</c> rounds the time since its input to a second.
    /// </summary>
    [TestMethod]
    public void AgoRoundsToSeconds()
    {
        string ago = GoTimeTestZones.Text(SprigDate.Ago(GoTime.Now().Add(-3 * GoDuration.Hour)));

        StringAssert.StartsWith(ago, "3h0m");
        Assert.IsFalse(ago.Contains('.', StringComparison.Ordinal), ago);
    }

    /// <summary>
    /// Verifies <c>date</c> on Unix seconds and on a time format the same instant in the local location.
    /// </summary>
    [TestMethod]
    public void DateFormatsInLocal()
    {
        byte[] fromSeconds = SprigDate.Date("2006-01-02 15:04:05.000 MST"u8, 1700000000);
        byte[] fromTime = SprigDate.Date("2006-01-02 15:04:05.000 MST"u8, GoTime.Unix(1700000000, 0).UTC());

        Assert.AreEqual(GoTimeTestZones.Text(GoTime.Unix(1700000000, 0).Local().Format("2006-01-02 15:04:05.000 MST"u8)), GoTimeTestZones.Text(fromSeconds));
        Assert.AreEqual(GoTimeTestZones.Text(fromSeconds), GoTimeTestZones.Text(fromTime));
        Assert.AreEqual(GoTimeTestZones.Text(SprigDate.HtmlDateInZone(GoTime.Unix(1700000000, 0), "Local"u8)), GoTimeTestZones.Text(SprigDate.HtmlDate(GoTime.Unix(1700000000, 0))));
    }
}
