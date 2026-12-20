using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace Picket.Report;

/// <summary>
/// Initializes <c>time.Local</c> on Windows as Go 1.24's <c>initLocalFromTZI</c> does (<c>src/time/zoneinfo_windows.go</c>).
/// </summary>
/// <remarks>
/// Go reads <c>GetTimeZoneInformation</c>, takes abbreviations from its CLDR table by the standard time name, and
/// repeats the current year's daylight saving rule for 100 years either side of now. Go ignores <c>TZ</c> on Windows.
/// When the standard name is not in the table, Go searches the registry for the English zone key with matching display
/// names; this uses <see cref="TimeZoneInfo.Local" />'s <see cref="TimeZoneInfo.Id" />, which is that key.
/// </remarks>
internal static unsafe partial class GoLocationWindows
{
    private const int InformationSize = 172;
    private const uint TimeZoneIdInvalid = 0xFFFFFFFF;
    private const long Alpha = long.MinValue;

    /// <summary>Fills a location from the Windows time zone settings.</summary>
    /// <param name="target">The location to fill.</param>
    internal static void InitializeLocal(GoLocation target)
    {
        byte[] buffer = new byte[InformationSize];
        uint result;
        fixed (byte* pointer = buffer)
        {
            result = GetTimeZoneInformation(pointer);
        }

        if (result == TimeZoneIdInvalid)
        {
            target.SetName("UTC"u8.ToArray());
            return;
        }

        ReadOnlySpan<byte> information = buffer;
        int bias = BinaryPrimitives.ReadInt32LittleEndian(information);
        string standardName = ReadName(information.Slice(4, 64));
        GoLocationWindowsSystemTime standardDate = ReadSystemTime(information.Slice(68, 16));
        int standardBias = BinaryPrimitives.ReadInt32LittleEndian(information[84..]);
        string daylightName = ReadName(information.Slice(88, 64));
        GoLocationWindowsSystemTime daylightDate = ReadSystemTime(information.Slice(152, 16));
        int daylightBias = BinaryPrimitives.ReadInt32LittleEndian(information[168..]);
        Abbreviate(standardName, daylightName, out string standardAbbreviation, out string daylightAbbreviation);
        Initialize(
            target,
            bias,
            standardBias,
            daylightBias,
            standardDate,
            daylightDate,
            Encoding.UTF8.GetBytes(standardAbbreviation),
            Encoding.UTF8.GetBytes(daylightAbbreviation),
            GoTime.Now().UTC().Year());
    }

    /// <summary>Fills a location from <c>TIME_ZONE_INFORMATION</c> fields.</summary>
    /// <param name="target">The location to fill.</param>
    /// <param name="bias">The bias in minutes west of UTC.</param>
    /// <param name="standardBias">The standard time bias in minutes.</param>
    /// <param name="daylightBias">The daylight time bias in minutes.</param>
    /// <param name="standardDate">The transition to standard time.</param>
    /// <param name="daylightDate">The transition to daylight time.</param>
    /// <param name="standardAbbreviation">The standard abbreviation.</param>
    /// <param name="daylightAbbreviation">The daylight abbreviation.</param>
    /// <param name="year">The current UTC year.</param>
    internal static void Initialize(
        GoLocation target,
        int bias,
        int standardBias,
        int daylightBias,
        GoLocationWindowsSystemTime standardDate,
        GoLocationWindowsSystemTime daylightDate,
        byte[] standardAbbreviation,
        byte[] daylightAbbreviation,
        long year)
    {
        byte[] name = "Local"u8.ToArray();
        if (standardDate.Month <= 0)
        {
            var only = new GoLocationZone(standardAbbreviation, -bias * 60, false);
            target.SetZones(name, [only], [new GoLocationTransition(Alpha, 0)], only);
            return;
        }

        GoLocationZone[] zones =
        [
            new GoLocationZone(standardAbbreviation, -(bias + standardBias) * 60, false),
            new GoLocationZone(daylightAbbreviation, -(bias + daylightBias) * 60, true),
        ];
        GoLocationWindowsSystemTime first = standardDate;
        GoLocationWindowsSystemTime second = daylightDate;
        byte firstIndex = 0;
        byte secondIndex = 1;
        if (first.Month > second.Month)
        {
            (first, second) = (second, first);
            (firstIndex, secondIndex) = (secondIndex, firstIndex);
        }

        var transitions = new GoLocationTransition[400];
        int index = 0;
        for (long y = year - 100; y < year + 100; y++)
        {
            transitions[index++] = new GoLocationTransition(PseudoUnix(y, first) - zones[secondIndex].Offset, firstIndex);
            transitions[index++] = new GoLocationTransition(PseudoUnix(y, second) - zones[firstIndex].Offset, secondIndex);
        }

        target.SetZones(name, zones, transitions, null);
    }

    private static long PseudoUnix(long year, GoLocationWindowsSystemTime date)
    {
        long day = 1;
        GoTime t = GoTime.Date(year, date.Month, day, date.Hour, date.Minute, date.Second, 0, GoLocation.Utc);
        long shift = date.DayOfWeek - t.Weekday();
        if (shift < 0)
        {
            shift += 7;
        }

        day += shift;
        long week = date.Day - 1;
        if (week < 4)
        {
            day += week * 7;
        }
        else
        {
            day += 4 * 7;
            if (day > GoTimeCalendar.DaysIn(date.Month, year))
            {
                day -= 7;
            }
        }

        return t.Unix() + ((day - 1) * GoTimeCalendar.SecondsPerDay);
    }

    private static void Abbreviate(string standardName, string daylightName, out string standard, out string daylight)
    {
        if (GoLocationWindowsAbbreviations.TryGet(standardName, out standard, out daylight))
        {
            return;
        }

        string? englishName = null;
        try
        {
            englishName = TimeZoneInfo.Local.Id;
        }
        catch (Exception exception) when (exception is InvalidTimeZoneException or TimeZoneNotFoundException or System.Security.SecurityException)
        {
        }

        if (englishName is not null && GoLocationWindowsAbbreviations.TryGet(englishName, out standard, out daylight))
        {
            return;
        }

        standard = ExtractCapitals(standardName);
        daylight = ExtractCapitals(daylightName);
    }

    private static string ExtractCapitals(string description)
    {
        var builder = new StringBuilder(description.Length);
        foreach (char c in description)
        {
            if (c is >= 'A' and <= 'Z')
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }

    private static string ReadName(ReadOnlySpan<byte> bytes)
    {
        var builder = new StringBuilder(32);
        for (int i = 0; i + 1 < bytes.Length; i += 2)
        {
            char c = (char)BinaryPrimitives.ReadUInt16LittleEndian(bytes[i..]);
            if (c == '\0')
            {
                break;
            }

            builder.Append(c);
        }

        return builder.ToString();
    }

    private static GoLocationWindowsSystemTime ReadSystemTime(ReadOnlySpan<byte> bytes)
    {
        return new GoLocationWindowsSystemTime(
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[2..]),
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[4..]),
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[6..]),
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[8..]),
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[10..]),
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[12..]));
    }

    [LibraryImport("kernel32.dll", EntryPoint = "GetTimeZoneInformation", SetLastError = true)]
    private static partial uint GetTimeZoneInformation(byte* information);
}
