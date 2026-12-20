namespace Picket.Report;

/// <summary>
/// The UTCTime and GeneralizedTime contents cryptobyte's <c>ReadASN1UTCTime</c> and
/// <c>ReadASN1GeneralizedTime</c> accept.
/// </summary>
/// <remarks>
/// cryptobyte parses with Go's <c>time.Parse</c> (layouts <c>060102150405Z0700</c>, falling back to
/// <c>0601021504Z0700</c>, and <c>20060102150405Z0700</c>) and rejects any value that does not format back to the
/// same text. Together these accept exactly the fixed-width digits with valid calendar fields followed by <c>Z</c>
/// or a nonzero <c>+hhmm</c> / <c>-hhmm</c> offset with <c>hh</c> at most 24 and <c>mm</c> at most 59.
/// </remarks>
internal static class GoX509Time
{
    /// <summary>Returns whether cryptobyte accepts UTCTime contents.</summary>
    /// <param name="value">The contents.</param>
    /// <returns>Whether the value is valid.</returns>
    internal static bool IsValidUtcTime(ReadOnlySpan<byte> value)
    {
        return IsCanonical(value, yearDigits: 2, hasSeconds: true) || IsCanonical(value, yearDigits: 2, hasSeconds: false);
    }

    /// <summary>Returns whether cryptobyte accepts GeneralizedTime contents.</summary>
    /// <param name="value">The contents.</param>
    /// <returns>Whether the value is valid.</returns>
    internal static bool IsValidGeneralizedTime(ReadOnlySpan<byte> value)
    {
        return IsCanonical(value, yearDigits: 4, hasSeconds: true);
    }

    private static bool IsCanonical(ReadOnlySpan<byte> value, int yearDigits, bool hasSeconds)
    {
        int fieldDigits = yearDigits + (hasSeconds ? 10 : 8);
        if (value.Length < fieldDigits + 1)
        {
            return false;
        }

        for (int i = 0; i < fieldDigits; i++)
        {
            if (value[i] is < (byte)'0' or > (byte)'9')
            {
                return false;
            }
        }

        int year = Number(value[..yearDigits]);
        if (yearDigits == 2)
        {
            year += year >= 69 ? 1900 : 2000;
        }

        int offset = yearDigits;
        int month = Number(value.Slice(offset, 2));
        int day = Number(value.Slice(offset + 2, 2));
        int hour = Number(value.Slice(offset + 4, 2));
        int minute = Number(value.Slice(offset + 6, 2));
        int second = hasSeconds ? Number(value.Slice(offset + 8, 2)) : 0;
        if (month is < 1 or > 12 || hour > 23 || minute > 59 || second > 59)
        {
            return false;
        }

        if (day < 1 || day > DaysIn(month, year))
        {
            return false;
        }

        ReadOnlySpan<byte> zone = value[fieldDigits..];
        if (zone.Length == 1)
        {
            return zone[0] == (byte)'Z';
        }

        if (zone.Length != 5 || (zone[0] != (byte)'+' && zone[0] != (byte)'-'))
        {
            return false;
        }

        for (int i = 1; i < 5; i++)
        {
            if (zone[i] is < (byte)'0' or > (byte)'9')
            {
                return false;
            }
        }

        int zoneHours = Number(zone.Slice(1, 2));
        int zoneMinutes = Number(zone.Slice(3, 2));
        return zoneHours <= 24 && zoneMinutes <= 59 && (zoneHours != 0 || zoneMinutes != 0);
    }

    private static int Number(ReadOnlySpan<byte> digits)
    {
        int value = 0;
        foreach (byte digit in digits)
        {
            value = (value * 10) + (digit - '0');
        }

        return value;
    }

    private static int DaysIn(int month, int year)
    {
        if (month == 2)
        {
            bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            return leap ? 29 : 28;
        }

        return month is 4 or 6 or 9 or 11 ? 30 : 31;
    }
}
