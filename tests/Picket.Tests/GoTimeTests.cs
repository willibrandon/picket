using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests the Go 1.24 <c>time.Time</c> port against values captured from Go 1.24.11.
/// </summary>
[TestClass]
public sealed class GoTimeTests
{
    /// <summary>
    /// Verifies every layout element, standard layout, and zone form formats as Go does.
    /// </summary>
    /// <param name="sec">The Unix seconds.</param>
    /// <param name="nsec">The nanoseconds.</param>
    /// <param name="zone">The test zone.</param>
    /// <param name="layout">The layout.</param>
    /// <param name="expected">Go's output.</param>
    [TestMethod]
    [DataRow(1234567890L, 0L, "UTC", "2006-01-02T15:04:05Z07:00", "2009-02-13T23:31:30Z")]
    [DataRow(1234567890L, 123456789L, "UTC", "2006-01-02T15:04:05.999999999Z07:00", "2009-02-13T23:31:30.123456789Z")]
    [DataRow(1234567890L, 120000000L, "UTC", "2006-01-02T15:04:05.999999999Z07:00", "2009-02-13T23:31:30.12Z")]
    [DataRow(1234567890L, 0L, "UTC", "Mon Jan _2 15:04:05 2006", "Fri Feb 13 23:31:30 2009")]
    [DataRow(1234567890L, 0L, "UTC", "Mon Jan _2 15:04:05 MST 2006", "Fri Feb 13 23:31:30 UTC 2009")]
    [DataRow(1234567890L, 0L, "UTC", "Mon Jan 02 15:04:05 -0700 2006", "Fri Feb 13 23:31:30 +0000 2009")]
    [DataRow(1234567890L, 0L, "UTC", "02 Jan 06 15:04 MST", "13 Feb 09 23:31 UTC")]
    [DataRow(1234567890L, 0L, "UTC", "Monday, 02-Jan-06 15:04:05 MST", "Friday, 13-Feb-09 23:31:30 UTC")]
    [DataRow(1234567890L, 0L, "UTC", "Mon, 02 Jan 2006 15:04:05 -0700", "Fri, 13 Feb 2009 23:31:30 +0000")]
    [DataRow(1234567890L, 0L, "UTC", "3:04PM", "11:31PM")]
    [DataRow(1234567890L, 5000000L, "UTC", "Jan _2 15:04:05.000", "Feb 13 23:31:30.005")]
    [DataRow(1234567890L, 0L, "UTC", "2006-01-02 15:04:05", "2009-02-13 23:31:30")]
    [DataRow(1234567890L, 0L, "UTC", "01/02 03:04:05PM '06 -0700", "02/13 11:31:30PM '09 +0000")]
    [DataRow(1234567890L, 0L, "fixed:XYZ:19800", "2006-01-02 15:04:05 MST Z07:00 -0700 -07 Z070000 -07:00:00", "2009-02-14 05:01:30 XYZ +05:30 +0530 +05 +053000 +05:30:00")]
    [DataRow(1234567890L, 0L, "fixed::-18000", "MST Z0700 Z07:00 Z07", "-0500 -0500 -05:00 -05")]
    [DataRow(1234567890L, 0L, "fixed::-1", "-07:00:00 Z07:00:00 -070000 MST", "+00:00:-01 +00:00:-01 +0000-01 +0000")]
    [DataRow(1234567890L, 0L, "fixed::0", "MST Z07:00 -07:00", "+0000 Z +00:00")]
    [DataRow(1234567890L, 0L, "fixed:ABC:-34200", "MST -07:00 Z0700", "ABC -09:30 -0930")]
    [DataRow(1L, 0L, "UTC", "_2 __2 002 2 02 Jan January Mon Monday", " 1   1 001 1 01 Jan January Thu Thursday")]
    [DataRow(3456000L, 0L, "UTC", "__2|002|_2", " 41|041|10")]
    [DataRow(25920000L, 0L, "UTC", "__2|002", "301|301")]
    [DataRow(0L, 0L, "UTC", "3:04:05 PM pm 03 15", "12:00:00 AM am 12 00")]
    [DataRow(43200L, 0L, "UTC", "3 PM 03pm", "12 PM 12pm")]
    [DataRow(46800L, 0L, "UTC", "3 03 15 PM", "1 01 13 PM")]
    [DataRow(1234567890L, 123456789L, "UTC", ".0 .00 .000 .0000000000 ,000", ".1 .12 .123 .123456789 ,123")]
    [DataRow(1234567890L, 123456789L, "UTC", ".9 .99 .999 .9999999999 ,999", ".1 .12 .123 .123456789 ,123")]
    [DataRow(1234567890L, 100000000L, "UTC", "05.999 05.000 05,9", "30.1 30.100 30,1")]
    [DataRow(1234567890L, 0L, "UTC", "05.999|05.000", "30|30.000")]
    [DataRow(1234567890L, 5L, "UTC", ".9|.99999999|.999999999", "||.000000005")]
    [DataRow(1234567890L, 0L, "UTC", "Janu Monx MSTx _2006 __2006 2006_2", "Janu Monx UTCx _2009  44009 200913")]
    [DataRow(1234567890L, 0L, "UTC", "jan mon mst", "jan mon mst")]
    [DataRow(1234567890L, 0L, "UTC", "Mondays Janx", "Fridays Janx")]
    [DataRow(-62135596801L, 0L, "UTC", "2006-01-02T15:04:05Z07:00", "0000-12-31T23:59:59Z")]
    [DataRow(253402300800L, 0L, "UTC", "2006 06", "10000 00")]
    [DataRow(-62198755200L, 0L, "UTC", "2006-01-02 06 Mon", "-0001-01-01 01 Fri")]
    [DataRow(1000000000000000L, 0L, "UTC", "2006-01-02T15:04:05", "31690708-07-05T01:46:40")]
    [DataRow(-1000000000000000L, 0L, "UTC", "2006-01-02T15:04:05 Mon", "-31686769-06-29T22:13:20 Sun")]
    [DataRow(1710053999L, 0L, "ny", "2006-01-02 15:04:05 MST -07:00", "2024-03-10 01:59:59 EST -05:00")]
    [DataRow(1710054000L, 0L, "ny", "2006-01-02 15:04:05 MST -07:00", "2024-03-10 03:00:00 EDT -04:00")]
    [DataRow(1730613599L, 0L, "ny", "2006-01-02 15:04:05 MST -07:00", "2024-11-03 01:59:59 EDT -04:00")]
    [DataRow(1730613600L, 0L, "ny", "2006-01-02 15:04:05 MST -07:00", "2024-11-03 01:00:00 EST -05:00")]
    [DataRow(4102444800L, 0L, "ny", "2006-01-02 15:04:05 MST", "2099-12-31 19:00:00 EST")]
    [DataRow(4118083200L, 0L, "ny", "2006-01-02 15:04:05 MST", "2100-06-30 20:00:00 EDT")]
    [DataRow(1700000000L, 0L, "lhw", "2006-01-02 15:04:05 MST -07:00", "2023-11-15 09:13:20 +11 +11:00")]
    [DataRow(1690000000L, 0L, "lhw", "2006-01-02 15:04:05 MST -07:00", "2023-07-22 14:56:40 +1030 +10:30")]
    [DataRow(-3000000000L, 0L, "kolkata", "2006-01-02 15:04:05 MST -07:00:00", "1874-12-08 00:01:10 MMT +05:21:10")]
    [DataRow(-2500000000L, 0L, "kolkata", "2006-01-02 15:04:05 MST -07:00:00", "1890-10-12 00:54:30 MMT +05:21:10")]
    [DataRow(-850000000L, 0L, "kolkata", "2006-01-02 15:04:05 MST -07:00:00", "1943-01-25 07:23:20 +0630 +06:30:00")]
    [DataRow(1700000000L, 0L, "kolkata", "2006-01-02 15:04:05 MST -07:00 Z07", "2023-11-15 03:43:20 IST +05:30 +05")]
    [DataRow(1234567890L, 0L, "UTC", "", "")]
    [DataRow(1234567890L, 0L, "UTC", "literal", "literal")]
    [DataRow(1234567890L, 0L, "UTC", "Jan_2", "Feb13")]
    public void FormatMatchesGo(long sec, long nsec, string zone, string layout, string expected)
    {
        GoTime t = GoTime.Unix(sec, nsec).In(GoTimeTestZones.Get(zone));

        Assert.AreEqual(expected, GoTimeTestZones.Text(t.Format(GoTimeTestZones.Utf8(layout))));
    }

    /// <summary>
    /// Verifies <c>String</c> and <c>GoString</c> match Go, including location naming.
    /// </summary>
    /// <param name="sec">The Unix seconds.</param>
    /// <param name="nsec">The nanoseconds.</param>
    /// <param name="zone">The test zone.</param>
    /// <param name="expectedString">Go's <c>String</c>.</param>
    /// <param name="expectedGoString">Go's <c>GoString</c>.</param>
    [TestMethod]
    [DataRow(1234567890L, 0L, "UTC", "2009-02-13 23:31:30 +0000 UTC", "time.Date(2009, time.February, 13, 23, 31, 30, 0, time.UTC)")]
    [DataRow(1234567890L, 1L, "fixed::-18000", "2009-02-13 18:31:30.000000001 -0500 -0500", "time.Date(2009, time.February, 13, 18, 31, 30, 1, time.Location(\"\"))")]
    [DataRow(-62135596800L, 0L, "UTC", "0001-01-01 00:00:00 +0000 UTC", "time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)")]
    [DataRow(1710054000L, 500L, "ny", "2024-03-10 03:00:00.0000005 -0400 EDT", "time.Date(2024, time.March, 10, 3, 0, 0, 500, time.Location(\"America/New_York\"))")]
    [DataRow(0L, 0L, "kolkata", "1970-01-01 05:30:00 +0530 IST", "time.Date(1970, time.January, 1, 5, 30, 0, 0, time.Location(\"Asia/Kolkata\"))")]
    [DataRow(1234567890L, 0L, "fixed:XYZ:19800", "2009-02-14 05:01:30 +0530 XYZ", "time.Date(2009, time.February, 14, 5, 1, 30, 0, time.Location(\"XYZ\"))")]
    public void StringAndGoStringMatchGo(long sec, long nsec, string zone, string expectedString, string expectedGoString)
    {
        GoTime t = GoTime.Unix(sec, nsec).In(GoTimeTestZones.Get(zone));

        Assert.AreEqual(expectedString, GoTimeTestZones.Text(t.String()));
        Assert.AreEqual(expectedGoString, GoTimeTestZones.Text(t.GoString()));
    }

    /// <summary>
    /// Verifies parsed times and parse error text match Go's <c>ParseInLocation</c>.
    /// </summary>
    /// <param name="zone">The test zone.</param>
    /// <param name="layout">The layout.</param>
    /// <param name="value">The value.</param>
    /// <param name="expected"><c>ok|</c> and Go's <c>String</c>, or <c>err|</c> and Go's error.</param>
    [TestMethod]
    [DataRow("UTC", "2006-01-02", "x", "err|parsing time \"x\" as \"2006-01-02\": cannot parse \"x\" as \"2006\"")]
    [DataRow("UTC", "2006-01-02", "2006-13-02", "err|parsing time \"2006-13-02\": month out of range")]
    [DataRow("UTC", "2006-01-02", "2006-02-30", "err|parsing time \"2006-02-30\": day out of range")]
    [DataRow("UTC", "2006-01-02", "2006-01-02x", "err|parsing time \"2006-01-02x\": extra text: \"x\"")]
    [DataRow("UTC", "2006-01-02", "2006-1-02", "err|parsing time \"2006-1-02\" as \"2006-01-02\": cannot parse \"1-02\" as \"01\"")]
    [DataRow("UTC", "2006-1-2", "2006-1-2", "ok|2006-01-02 00:00:00 +0000 UTC")]
    [DataRow("UTC", "2006 Jan 2", "2004 Feb 29", "ok|2004-02-29 00:00:00 +0000 UTC")]
    [DataRow("UTC", "2006 Jan 2", "2005 Feb 29", "err|parsing time \"2005 Feb 29\": day out of range")]
    [DataRow("UTC", "15:04", "24:00", "err|parsing time \"24:00\": hour out of range")]
    [DataRow("UTC", "15:04", "23:60", "err|parsing time \"23:60\": minute out of range")]
    [DataRow("UTC", "15:04:05", "23:59:60", "err|parsing time \"23:59:60\": second out of range")]
    [DataRow("UTC", "3:04PM", "13:00PM", "err|parsing time \"13:00PM\": hour out of range")]
    [DataRow("UTC", "3:04PM", "12:00AM", "ok|0000-01-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "3:04PM", "12:30PM", "ok|0000-01-01 12:30:00 +0000 UTC")]
    [DataRow("UTC", "2006-002", "2004-060", "ok|2004-02-29 00:00:00 +0000 UTC")]
    [DataRow("UTC", "2006-002", "2006-366", "err|parsing time \"2006-366\": day-of-year out of range")]
    [DataRow("UTC", "2006-01-002", "2006-02-032", "ok|2006-02-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "2006-01-02-002", "2006-02-02-032", "err|parsing time \"2006-02-02-032\": day-of-year does not match day")]
    [DataRow("UTC", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05Z", "ok|2006-01-02 15:04:05 +0000 UTC")]
    [DataRow("UTC", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05.123456789+07:00", "ok|2006-01-02 15:04:05.123456789 +0700 +0700")]
    [DataRow("UTC", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05,5Z", "ok|2006-01-02 15:04:05.5 +0000 UTC")]
    [DataRow("UTC", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05+24:00", "ok|2006-01-02 15:04:05 +2400 +2400")]
    [DataRow("UTC", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05", "err|parsing time \"2006-01-02T15:04:05\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"\" as \"Z07:00\"")]
    [DataRow("UTC", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05+25:00", "err|parsing time \"2006-01-02T15:04:05+25:00\": time zone offset hour out of range")]
    [DataRow("ny", "2006-01-02T15:04:05Z07:00", "2024-07-04T12:00:00-04:00", "ok|2024-07-04 12:00:00 -0400 EDT")]
    [DataRow("ny", "2006-01-02T15:04:05Z07:00", "2024-07-04T12:00:00-05:00", "ok|2024-07-04 12:00:00 -0500 -0500")]
    [DataRow("ny", "2006-01-02 15:04 MST", "2024-07-04 12:00 EDT", "ok|2024-07-04 12:00:00 +0000 EDT")]
    [DataRow("ny", "2006-01-02 15:04 MST", "2024-01-04 12:00 EDT", "ok|2024-01-04 12:00:00 +0000 EDT")]
    [DataRow("ny", "2006-01-02 15:04 MST", "2024-07-04 12:00 PDT", "ok|2024-07-04 12:00:00 +0000 PDT")]
    [DataRow("ny", "2006-01-02 15:04", "2024-03-10 02:30", "ok|2024-03-10 01:30:00 -0500 EST")]
    [DataRow("ny", "2006-01-02 15:04", "2024-11-03 01:30", "ok|2024-11-03 01:30:00 -0400 EDT")]
    [DataRow("UTC", "MST", "GMT+5", "ok|0000-01-01 05:00:00 +0500 GMT+5")]
    [DataRow("UTC", "MST", "GMT-11", "ok|-0001-12-31 13:00:00 -1100 GMT-11")]
    [DataRow("UTC", "MST", "ChST", "ok|0000-01-01 00:00:00 +0000 ChST")]
    [DataRow("UTC", "MST", "ABCDEF", "err|parsing time \"ABCDEF\" as \"MST\": cannot parse \"ABCDEF\" as \"MST\"")]
    [DataRow("UTC", "MST", "AB", "err|parsing time \"AB\" as \"MST\": cannot parse \"AB\" as \"MST\"")]
    [DataRow("UTC", "MST", "UTC", "ok|0000-01-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "-07:00:00", "-00:00:01", "ok|0000-01-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "-07:00:00", "+25:00:00", "err|parsing time \"+25:00:00\": time zone offset hour out of range")]
    [DataRow("UTC", "-07:00", "+12:61", "err|parsing time \"+12:61\": time zone offset minute out of range")]
    [DataRow("UTC", "-0700", "x1200", "err|parsing time \"x1200\" as \"-0700\": cannot parse \"x1200\" as \"-0700\"")]
    [DataRow("UTC", "Z07:00", "Z", "ok|0000-01-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "Z07:00", "+05:30", "ok|0000-01-01 00:00:00 +0530 +0530")]
    [DataRow("UTC", ".000", ".12", "err|parsing time \".12\" as \".000\": cannot parse \".12\" as \".000\"")]
    [DataRow("UTC", ".000", ".-12", "err|parsing time \".-12\": fractional second out of range")]
    [DataRow("UTC", "05.999", "05.1234567891", "ok|0000-01-01 00:00:05.123456789 +0000 UTC")]
    [DataRow("UTC", "05", "05.123", "ok|0000-01-01 00:00:05.123 +0000 UTC")]
    [DataRow("UTC", "06", "+1", "ok|2001-01-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "06", "69", "ok|1969-01-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "2006", "+123", "err|parsing time \"+123\" as \"2006\": cannot parse \"+123\" as \"2006\"")]
    [DataRow("UTC", "Mon Jan 2", "tue FEB 3", "ok|0000-02-03 00:00:00 +0000 UTC")]
    [DataRow("UTC", "January", "Janu", "err|parsing time \"Janu\" as \"January\": cannot parse \"Janu\" as \"January\"")]
    [DataRow("UTC", "2006 01", "2006   01", "ok|2006-01-01 00:00:00 +0000 UTC")]
    [DataRow("UTC", "2006 01", "200601", "err|parsing time \"200601\" as \"2006 01\": cannot parse \"01\" as \" \"")]
    [DataRow("UTC", "", "x", "err|parsing time \"x\": extra text: \"x\"")]
    [DataRow("UTC", "2006", "a\"b\\c\u0001\u007F\u00E9", "err|parsing time \"a\\\"b\\\\c\\x01\u007F\\xc3\\xa9\" as \"2006\": cannot parse \"a\\\"b\\\\c\\x01\u007F\\xc3\\xa9\" as \"2006\"")]
    [DataRow("UTC", "__2", "  7", "ok|0000-01-07 00:00:00 +0000 UTC")]
    [DataRow("UTC", "_2 Jan 2006", " 7 Jan 2006", "ok|2006-01-07 00:00:00 +0000 UTC")]
    [DataRow("kolkata", "2006-01-02 15:04 MST", "1940-01-01 00:00 IST", "ok|1940-01-01 00:00:00 +0530 IST")]
    public void ParseInLocationMatchesGo(string zone, string layout, string value, string expected)
    {
        bool ok = GoTime.TryParseInLocation(
            GoTimeTestZones.Utf8(layout),
            GoTimeTestZones.Utf8(value),
            GoTimeTestZones.Get(zone),
            out GoTime t,
            out byte[]? error);

        string actual = ok ? "ok|" + GoTimeTestZones.Text(t.String()) : "err|" + GoTimeTestZones.Text(error);
        Assert.AreEqual(expected, actual);
        if (!ok)
        {
            Assert.IsTrue(t.IsZero());
        }
    }

    /// <summary>
    /// Verifies parse errors escape invalid UTF-8 and control bytes as Go's time package does.
    /// </summary>
    [TestMethod]
    public void ParseErrorsQuoteBytesAsGo()
    {
        Assert.IsFalse(GoTime.TryParseInLocation("2006"u8, [0xFF, (byte)'A'], GoLocation.Utc, out _, out byte[]? invalid));
        Assert.AreEqual("parsing time \"\\xffA\" as \"2006\": cannot parse \"\\xffA\" as \"2006\"", GoTimeTestZones.Text(invalid));

        Assert.IsFalse(GoTime.TryParseInLocation([0xFF, .. "2006"u8], [0xFF, .. "20x"u8], GoLocation.Utc, out _, out byte[]? prefix));
        Assert.AreEqual("parsing time \"\\xff20x\" as \"\\xff2006\": cannot parse \"20x\" as \"2006\"", GoTimeTestZones.Text(prefix));

        Assert.IsFalse(GoTime.TryParseInLocation("2006"u8, "\uFFFD"u8, GoLocation.Utc, out _, out byte[]? replacement));
        Assert.AreEqual("parsing time \"\\xef\\xbf\\xbd\" as \"2006\": cannot parse \"\\xef\\xbf\\xbd\" as \"2006\"", GoTimeTestZones.Text(replacement));
    }

    /// <summary>
    /// Verifies <c>time.Date</c> normalizes out-of-range fields and resolves DST gaps and overlaps as Go does.
    /// </summary>
    /// <param name="year">The year.</param>
    /// <param name="month">The month.</param>
    /// <param name="day">The day.</param>
    /// <param name="hour">The hour.</param>
    /// <param name="min">The minute.</param>
    /// <param name="sec">The second.</param>
    /// <param name="nsec">The nanosecond.</param>
    /// <param name="zone">The test zone.</param>
    /// <param name="expected">Go's <c>String</c>.</param>
    [TestMethod]
    [DataRow(2024L, 2L, 30L, 0L, 0L, 0L, 0L, "UTC", "2024-03-01 00:00:00 +0000 UTC")]
    [DataRow(2024L, 13L, 1L, 0L, 0L, 0L, 0L, "UTC", "2025-01-01 00:00:00 +0000 UTC")]
    [DataRow(2024L, 0L, 0L, 0L, 0L, 0L, 0L, "UTC", "2023-11-30 00:00:00 +0000 UTC")]
    [DataRow(2024L, 1L, 1L, 24L, 60L, 60L, 1000000000L, "UTC", "2024-01-02 01:01:01 +0000 UTC")]
    [DataRow(2024L, -1L, -1L, -1L, -1L, -1L, -1L, "UTC", "2023-10-29 22:58:58.999999999 +0000 UTC")]
    [DataRow(2024L, 3L, 10L, 2L, 30L, 0L, 0L, "ny", "2024-03-10 01:30:00 -0500 EST")]
    [DataRow(2024L, 11L, 3L, 1L, 30L, 0L, 0L, "ny", "2024-11-03 01:30:00 -0400 EDT")]
    [DataRow(0L, 1L, 1L, 0L, 0L, 0L, 0L, "UTC", "0000-01-01 00:00:00 +0000 UTC")]
    [DataRow(10000L, 1L, 1L, 0L, 0L, 0L, 0L, "fixed::3600", "10000-01-01 00:00:00 +0100 +0100")]
    [DataRow(1000000000L, 1L, 1L, 0L, 0L, 0L, 0L, "UTC", "1000000000-01-01 00:00:00 +0000 UTC")]
    [DataRow(2023L, 10L, 1L, 2L, 15L, 0L, 0L, "lhw", "2023-10-01 02:45:00 +1100 +11")]
    public void DateNormalizesAsGo(long year, long month, long day, long hour, long min, long sec, long nsec, string zone, string expected)
    {
        GoTime t = GoTime.Date(year, month, day, hour, min, sec, nsec, GoTimeTestZones.Get(zone));

        Assert.AreEqual(expected, GoTimeTestZones.Text(t.String()));
    }

    /// <summary>
    /// Verifies <c>AddDate</c> normalizes month overflow from January 31 as Go does.
    /// </summary>
    /// <param name="years">The years.</param>
    /// <param name="months">The months.</param>
    /// <param name="days">The days.</param>
    /// <param name="expected">Go's <c>String</c>.</param>
    [TestMethod]
    [DataRow(0L, 1L, 0L, "2024-03-02 12:00:00 +0000 UTC")]
    [DataRow(0L, 13L, 0L, "2025-03-03 12:00:00 +0000 UTC")]
    [DataRow(1L, 1L, 29L, "2025-04-01 12:00:00 +0000 UTC")]
    [DataRow(-1L, 0L, 0L, "2023-01-31 12:00:00 +0000 UTC")]
    [DataRow(0L, 0L, -31L, "2023-12-31 12:00:00 +0000 UTC")]
    [DataRow(0L, -25L, 0L, "2021-12-31 12:00:00 +0000 UTC")]
    public void AddDateNormalizesAsGo(long years, long months, long days, string expected)
    {
        GoTime t = GoTime.Date(2024, 1, 31, 12, 0, 0, 0, GoLocation.Utc);

        Assert.AreEqual(expected, GoTimeTestZones.Text(t.AddDate(years, months, days).String()));
    }

    /// <summary>
    /// Verifies <c>AddDate</c> keeps the wall clock across a DST change in a TZ-rule zone.
    /// </summary>
    [TestMethod]
    public void AddDateKeepsWallClockAcrossDst()
    {
        GoTime leap = GoTime.Date(2024, 2, 29, 0, 0, 0, 0, GoTimeTestZones.Get("ny"));

        Assert.AreEqual("2025-03-01 00:00:00 -0500 EST", GoTimeTestZones.Text(leap.AddDate(1, 0, 0).String()));
        Assert.AreEqual("2024-03-09 00:00:00 -0500 EST", GoTimeTestZones.Text(leap.AddDate(0, 0, 9).String()));
    }

    /// <summary>
    /// Verifies <c>Round</c> and <c>Truncate</c> use Go's multiples since the zero time, including odd divisors.
    /// </summary>
    /// <param name="d">The duration.</param>
    /// <param name="rounded">Go's rounded <c>String</c>.</param>
    /// <param name="truncated">Go's truncated <c>String</c>.</param>
    [TestMethod]
    [DataRow(0L, "2009-02-13 23:31:30.987654321 +0000 UTC", "2009-02-13 23:31:30.987654321 +0000 UTC")]
    [DataRow(-1L, "2009-02-13 23:31:30.987654321 +0000 UTC", "2009-02-13 23:31:30.987654321 +0000 UTC")]
    [DataRow(1L, "2009-02-13 23:31:30.987654321 +0000 UTC", "2009-02-13 23:31:30.987654321 +0000 UTC")]
    [DataRow(7L, "2009-02-13 23:31:30.987654318 +0000 UTC", "2009-02-13 23:31:30.987654318 +0000 UTC")]
    [DataRow(1000L, "2009-02-13 23:31:30.987654 +0000 UTC", "2009-02-13 23:31:30.987654 +0000 UTC")]
    [DataRow(1000000L, "2009-02-13 23:31:30.988 +0000 UTC", "2009-02-13 23:31:30.987 +0000 UTC")]
    [DataRow(1000000000L, "2009-02-13 23:31:31 +0000 UTC", "2009-02-13 23:31:30 +0000 UTC")]
    [DataRow(60000000000L, "2009-02-13 23:32:00 +0000 UTC", "2009-02-13 23:31:00 +0000 UTC")]
    [DataRow(3600000000000L, "2009-02-14 00:00:00 +0000 UTC", "2009-02-13 23:00:00 +0000 UTC")]
    [DataRow(86400000000000L, "2009-02-14 00:00:00 +0000 UTC", "2009-02-13 00:00:00 +0000 UTC")]
    [DataRow(604800000000000L, "2009-02-16 00:00:00 +0000 UTC", "2009-02-09 00:00:00 +0000 UTC")]
    [DataRow(999999999L, "2009-02-13 23:31:30.629835246 +0000 UTC", "2009-02-13 23:31:30.629835246 +0000 UTC")]
    [DataRow(1000000001L, "2009-02-13 23:31:31.370164628 +0000 UTC", "2009-02-13 23:31:30.370164627 +0000 UTC")]
    [DataRow(9223372036854775807L, "2046-12-09 22:30:57.983430649 +0000 UTC", "1754-08-30 22:43:41.128654842 +0000 UTC")]
    public void RoundAndTruncateMatchGo(long d, string rounded, string truncated)
    {
        GoTime t = GoTime.Unix(1234567890, 987654321).UTC();

        Assert.AreEqual(rounded, GoTimeTestZones.Text(t.Round(d).String()));
        Assert.AreEqual(truncated, GoTimeTestZones.Text(t.Truncate(d).String()));
    }

    /// <summary>
    /// Verifies <c>Round</c> and <c>Truncate</c> before the Unix epoch match Go.
    /// </summary>
    /// <param name="d">The duration.</param>
    /// <param name="rounded">Go's rounded <c>String</c>.</param>
    /// <param name="truncated">Go's truncated <c>String</c>.</param>
    [TestMethod]
    [DataRow(1000000000L, "1930-11-18 00:28:31 +0000 UTC", "1930-11-18 00:28:30 +0000 UTC")]
    [DataRow(3600000000000L, "1930-11-18 00:00:00 +0000 UTC", "1930-11-18 00:00:00 +0000 UTC")]
    [DataRow(1000000001L, "1930-11-18 00:28:30.90102885 +0000 UTC", "1930-11-18 00:28:30.90102885 +0000 UTC")]
    public void RoundAndTruncateBeforeEpochMatchGo(long d, string rounded, string truncated)
    {
        GoTime t = GoTime.Unix(-1234567890, 987654321).UTC();

        Assert.AreEqual(rounded, GoTimeTestZones.Text(t.Round(d).String()));
        Assert.AreEqual(truncated, GoTimeTestZones.Text(t.Truncate(d).String()));
    }

    /// <summary>
    /// Verifies calendar accessors, zone lookups, Unix conversions, and marshalers match Go, including range errors.
    /// </summary>
    /// <param name="sec">The Unix seconds; the time has 500 milliseconds.</param>
    /// <param name="zone">The test zone.</param>
    /// <param name="expected">The accessor values joined by <c>|</c>.</param>
    /// <param name="json">Go's <c>MarshalJSON</c> result and error.</param>
    /// <param name="text">Go's <c>MarshalText</c> result and error.</param>
    /// <param name="binary">Go's <c>MarshalBinary</c> result in hex and error.</param>
    [TestMethod]
    [DataRow(1234567890L, "UTC", "2009|2|13|23|31|30|44|Friday|2009|7|UTC|0|false|1234567890500|1234567890500000|1234567890500000000", "\"2009-02-13T23:31:30.5Z\"|<nil>", "2009-02-13T23:31:30.5Z|<nil>", "010000000ec127f9d21dcd6500ffff|<nil>")]
    [DataRow(-62135596801L, "UTC", "0|12|31|23|59|59|366|Sunday|0|52|UTC|0|false|-62135596800500|-62135596800500000|-6795364579371345152", "\"0000-12-31T23:59:59.5Z\"|<nil>", "0000-12-31T23:59:59.5Z|<nil>", "01ffffffffffffffff1dcd6500ffff|<nil>")]
    [DataRow(253402300800L, "UTC", "10000|1|1|0|0|0|1|Saturday|9999|52|UTC|0|false|253402300800500|253402300800500000|-4852116231433722624", "|Time.MarshalJSON: year outside of range [0,9999]", "|Time.MarshalText: year outside of range [0,9999]", "0100000049778638801dcd6500ffff|<nil>")]
    [DataRow(1735603200L, "UTC", "2024|12|31|0|0|0|366|Tuesday|2025|1|UTC|0|false|1735603200500|1735603200500000|1735603200500000000", "\"2024-12-31T00:00:00.5Z\"|<nil>", "2024-12-31T00:00:00.5Z|<nil>", "010000000edf052b001dcd6500ffff|<nil>")]
    [DataRow(1704067200L, "UTC", "2024|1|1|0|0|0|1|Monday|2024|1|UTC|0|false|1704067200500|1704067200500000|1704067200500000000", "\"2024-01-01T00:00:00.5Z\"|<nil>", "2024-01-01T00:00:00.5Z|<nil>", "010000000edd23f7801dcd6500ffff|<nil>")]
    [DataRow(1710054000L, "ny", "2024|3|10|3|0|0|70|Sunday|2024|10|EDT|-14400|true|1710054000500|1710054000500000|1710054000500000000", "\"2024-03-10T03:00:00.5-04:00\"|<nil>", "2024-03-10T03:00:00.5-04:00|<nil>", "010000000edd7f51701dcd6500ff10|<nil>")]
    [DataRow(1700000000L, "fixed::-1", "2023|11|14|22|13|19|318|Tuesday|2023|46||-1|false|1700000000500|1700000000500000|1700000000500000000", "\"2023-11-14T22:13:19.5+00:00\"|<nil>", "2023-11-14T22:13:19.5+00:00|<nil>", "020000000edce5e8001dcd65000000ff|<nil>")]
    public void AccessorsAndMarshalersMatchGo(long sec, string zone, string expected, string json, string text, string binary)
    {
        GoTime t = GoTime.Unix(sec, 500_000_000).In(GoTimeTestZones.Get(zone));
        (long isoYear, long isoWeek) = t.ISOWeek();
        (byte[] name, long offset) = t.Zone();
        string actual = string.Join(
            "|",
            t.Year(),
            t.Month(),
            t.Day(),
            t.Hour(),
            t.Minute(),
            t.Second(),
            t.YearDay(),
            GoTimeTestZones.Text(GoTimeNames.WeekdayString(t.Weekday())),
            isoYear,
            isoWeek,
            GoTimeTestZones.Text(name),
            offset,
            t.IsDST() ? "true" : "false",
            t.UnixMilli(),
            t.UnixMicro(),
            t.UnixNano());
        Assert.AreEqual(expected, actual);

        bool jsonOk = t.TryMarshalJson(out byte[]? jsonBytes, out byte[]? jsonError);
        Assert.AreEqual(json, (jsonOk ? GoTimeTestZones.Text(jsonBytes) : string.Empty) + "|" + (jsonOk ? "<nil>" : GoTimeTestZones.Text(jsonError)));
        bool textOk = t.TryMarshalText(out byte[]? textBytes, out byte[]? textError);
        Assert.AreEqual(text, (textOk ? GoTimeTestZones.Text(textBytes) : string.Empty) + "|" + (textOk ? "<nil>" : GoTimeTestZones.Text(textError)));
        bool binaryOk = t.TryMarshalBinary(out byte[]? binaryBytes, out byte[]? binaryError);
        Assert.AreEqual(binary, Convert.ToHexStringLower(binaryBytes ?? []) + "|" + (binaryOk ? "<nil>" : GoTimeTestZones.Text(binaryError)));
    }

    /// <summary>
    /// Verifies the monotonic suffix of <c>String</c>, and that <c>Add</c> keeps it unless it overflows and <c>Round</c> drops it.
    /// </summary>
    /// <param name="wallSeconds">The seconds since 1885 in Go's <c>wall</c> field.</param>
    /// <param name="nsec">The nanoseconds.</param>
    /// <param name="mono">The monotonic reading.</param>
    /// <param name="expected">Go's <c>String</c>.</param>
    /// <param name="plusSecond">Go's <c>String</c> after adding one second.</param>
    /// <param name="plusMax">Go's <c>String</c> after adding the maximum duration.</param>
    /// <param name="rounded">Go's <c>String</c> after rounding to a second.</param>
    [TestMethod]
    [DataRow(4354000000UL, 123456789UL, 1L, "2022-12-22 12:26:40.123456789 +0000 UTC m=+0.000000001", "2022-12-22 12:26:41.123456789 +0000 UTC m=+1.000000001", "2315-04-03 12:13:56.978232596 +0000 UTC", "2022-12-22 12:26:40 +0000 UTC")]
    [DataRow(4354000000UL, 0UL, 1234567890123L, "2022-12-22 12:26:40 +0000 UTC m=+1234.567890123", "2022-12-22 12:26:41 +0000 UTC m=+1235.567890123", "2315-04-03 12:13:56.854775807 +0000 UTC", "2022-12-22 12:26:40 +0000 UTC")]
    [DataRow(4354000000UL, 5UL, -2500000000L, "2022-12-22 12:26:40.000000005 +0000 UTC m=-2.500000000", "2022-12-22 12:26:41.000000005 +0000 UTC m=-1.500000000", "2315-04-03 12:13:56.854775812 +0000 UTC", "2022-12-22 12:26:40 +0000 UTC")]
    [DataRow(4354000000UL, 0UL, 1000000000000000007L, "2022-12-22 12:26:40 +0000 UTC m=+1000000000.000000007", "2022-12-22 12:26:41 +0000 UTC m=+1000000001.000000007", "2315-04-03 12:13:56.854775807 +0000 UTC", "2022-12-22 12:26:40 +0000 UTC")]
    [DataRow(0UL, 0UL, -9223372036854775808L, "1885-01-01 00:00:00 +0000 UTC m=-9223372036.854775808", "1885-01-01 00:00:01 +0000 UTC m=-9223372035.854775808", "2177-04-11 23:47:16.854775807 +0000 UTC", "1885-01-01 00:00:00 +0000 UTC")]
    [DataRow(8589934591UL, 999999999UL, 9223372036854775807L, "2157-03-16 12:56:31.999999999 +0000 UTC m=+9223372036.854775807", "2157-03-16 12:56:32.999999999 +0000 UTC", "2449-06-25 12:43:48.854775806 +0000 UTC", "2157-03-16 12:56:32 +0000 UTC")]
    public void MonotonicReadingMatchesGo(ulong wallSeconds, ulong nsec, long mono, string expected, string plusSecond, string plusMax, string rounded)
    {
        GoTime t = GoTime.FromEncoding((1UL << 63) | (wallSeconds << 30) | nsec, mono, null);

        Assert.AreEqual(expected, GoTimeTestZones.Text(t.String()));
        Assert.AreEqual(plusSecond, GoTimeTestZones.Text(t.Add(GoDuration.Second).String()));
        Assert.AreEqual(plusMax, GoTimeTestZones.Text(t.Add(GoDuration.MaxDuration).String()));
        Assert.AreEqual(rounded, GoTimeTestZones.Text(t.Round(GoDuration.Second).String()));
    }

    /// <summary>
    /// Verifies <c>Now</c> is local with a monotonic reading that <c>Since</c> and <c>Sub</c> use.
    /// </summary>
    [TestMethod]
    public void NowCarriesMonotonicReading()
    {
        GoTime first = GoTime.Now();
        GoTime second = GoTime.Now();

        Assert.IsTrue(first.HasMonotonicReading);
        Assert.AreSame(GoLocation.Local, first.Location());
        StringAssert.Contains(GoTimeTestZones.Text(first.String()), " m=+");
        Assert.IsGreaterThanOrEqualTo(0L, second.Sub(first));
        long since = GoTime.Since(first);
        Assert.IsGreaterThanOrEqualTo(0L, since);
        Assert.IsLessThan(60 * GoDuration.Second, since);
        Assert.IsFalse(first.Round(0).HasMonotonicReading);
        Assert.IsFalse(first.UTC().HasMonotonicReading);
        Assert.AreEqual("time.Local", GoTimeTestZones.Text(first.GoString())[^11..^1]);
    }

    /// <summary>
    /// Verifies month and weekday names, including Go's forms for out-of-range values.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="month">Go's <c>Month.String</c>.</param>
    /// <param name="weekday">Go's <c>Weekday.String</c>.</param>
    [TestMethod]
    [DataRow(0L, "%!Month(0)", "Sunday")]
    [DataRow(1L, "January", "Monday")]
    [DataRow(6L, "June", "Saturday")]
    [DataRow(7L, "July", "%!Weekday(7)")]
    [DataRow(12L, "December", "%!Weekday(12)")]
    [DataRow(13L, "%!Month(13)", "%!Weekday(13)")]
    [DataRow(-1L, "%!Month(18446744073709551615)", "%!Weekday(18446744073709551615)")]
    [DataRow(-9223372036854775808L, "%!Month(9223372036854775808)", "%!Weekday(9223372036854775808)")]
    public void MonthAndWeekdayStringsMatchGo(long value, string month, string weekday)
    {
        Assert.AreEqual(month, GoTimeTestZones.Text(GoTimeNames.MonthString(value)));
        Assert.AreEqual(weekday, GoTimeTestZones.Text(GoTimeNames.WeekdayString(value)));
    }

    /// <summary>
    /// Verifies the zero value is Go's zero time and <c>AppendFormat</c> keeps its prefix.
    /// </summary>
    [TestMethod]
    public void ZeroTimeAndAppendFormatMatchGo()
    {
        GoTime zero = default;

        Assert.IsTrue(zero.IsZero());
        Assert.AreEqual("0001-01-01 00:00:00 +0000 UTC", GoTimeTestZones.Text(zero.String()));
        Assert.AreEqual("0001-01-01T00:00:00Z", GoTimeTestZones.Text(zero.Format("2006-01-02T15:04:05.999999999Z07:00"u8)));
        Assert.AreEqual("time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)", GoTimeTestZones.Text(zero.GoString()));
        Assert.AreEqual("x:2009 UTC", GoTimeTestZones.Text(GoTime.Unix(1234567890, 0).UTC().AppendFormat("x:"u8, "2006 MST"u8)));
    }

    /// <summary>
    /// Verifies Go's <c>==</c> compares the location reference while <c>Equal</c> compares instants.
    /// </summary>
    [TestMethod]
    public void EqualityFollowsGo()
    {
        GoTime instant = GoTime.Unix(5, 0);

        Assert.AreEqual(instant.UTC(), instant.In(GoLocation.Utc));
        Assert.AreEqual(instant.In(GoLocation.FixedZone([], 3600)), instant.In(GoLocation.FixedZone([], 3600)));
        Assert.AreNotEqual(instant.In(GoLocation.FixedZone("A"u8, 3600)), instant.In(GoLocation.FixedZone("A"u8, 3600)));
        Assert.IsTrue(instant.In(GoLocation.FixedZone("A"u8, 3600)).Equal(instant.UTC()));
        Assert.AreEqual(0L, instant.Compare(instant.UTC()));
        Assert.AreEqual(-1L, instant.Compare(instant.Add(1)));
    }

    /// <summary>
    /// Verifies a nil location panics with Go's message, as <c>text/template</c> reports it.
    /// </summary>
    [TestMethod]
    public void InWithNilLocationPanicsAsGo()
    {
        GoTimePanicException exception = Assert.ThrowsExactly<GoTimePanicException>(() => GoTime.Unix(0, 0).In(null));

        Assert.AreEqual("time: missing Location in call to Time.In", exception.Message);
        Assert.AreEqual("UTC", GoTimeTestZones.Text(GoLocation.String(null)));
    }
}
