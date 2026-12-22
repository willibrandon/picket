namespace Picket.Report;

/// <summary>
/// Evaluates the POSIX TZ string that a TZif file's footer carries for instants after its last transition, as Go 1.24's
/// <c>tzset</c> does (<c>src/time/zoneinfo.go</c>).
/// </summary>
internal static class GoLocationTzset
{
    private static readonly byte[] s_defaultRules = ",M3.2.0,M11.1.0"u8.ToArray();

    /// <summary>Gets the zone in effect at <paramref name="sec" /> under a TZ string.</summary>
    /// <param name="value">The TZ string, such as <c>EST5EDT,M3.2.0,M11.1.0</c>.</param>
    /// <param name="lastTransition">The last explicit transition, used as the start of a rule-less standard zone.</param>
    /// <param name="sec">The Unix second.</param>
    /// <param name="result">The zone.</param>
    /// <returns><see langword="false" /> when the TZ string is malformed.</returns>
    internal static bool TryLookup(ReadOnlySpan<byte> value, long lastTransition, long sec, out GoLocationLookup result)
    {
        result = default;
        ReadOnlySpan<byte> s = value;
        if (!TryName(ref s, out ReadOnlySpan<byte> stdName) || !TryOffset(ref s, out long stdOffset))
        {
            return false;
        }

        stdOffset = -stdOffset;
        if (s.IsEmpty || s[0] == ',')
        {
            result = new GoLocationLookup(stdName.ToArray(), (int)stdOffset, lastTransition, long.MaxValue, false);
            return true;
        }

        if (!TryName(ref s, out ReadOnlySpan<byte> dstName))
        {
            return false;
        }

        long dstOffset;
        if (s.IsEmpty || s[0] == ',')
        {
            dstOffset = stdOffset + GoTimeCalendar.SecondsPerHour;
        }
        else
        {
            if (!TryOffset(ref s, out dstOffset))
            {
                return false;
            }

            dstOffset = -dstOffset;
        }

        if (s.IsEmpty)
        {
            s = s_defaultRules;
        }

        if (s[0] != ',' && s[0] != ';')
        {
            return false;
        }

        s = s[1..];
        if (!TryRule(ref s, out GoLocationRule startRule) || s.IsEmpty || s[0] != ',')
        {
            return false;
        }

        s = s[1..];
        if (!TryRule(ref s, out GoLocationRule endRule) || !s.IsEmpty)
        {
            return false;
        }

        long year = GoTimeCalendar.YearYearDay(GoTimeCalendar.UnixToAbsoluteSeconds(sec) / (ulong)GoTimeCalendar.SecondsPerDay, out long yearDay);
        long yearSecond = unchecked(((yearDay - 1) * GoTimeCalendar.SecondsPerDay) + (sec % GoTimeCalendar.SecondsPerDay));
        long yearStart = unchecked(sec - yearSecond);
        long startSec = RuleTime(year, startRule, stdOffset);
        long endSec = RuleTime(year, endRule, dstOffset);
        bool dstIsDst = true;
        bool stdIsDst = false;
        if (endSec < startSec)
        {
            (startSec, endSec) = (endSec, startSec);
            ReadOnlySpan<byte> name = stdName;
            stdName = dstName;
            dstName = name;
            (stdOffset, dstOffset) = (dstOffset, stdOffset);
            (stdIsDst, dstIsDst) = (dstIsDst, stdIsDst);
        }

        unchecked
        {
            if (yearSecond < startSec)
            {
                result = new GoLocationLookup(stdName.ToArray(), (int)stdOffset, yearStart, startSec + yearStart, stdIsDst);
            }
            else if (yearSecond >= endSec)
            {
                result = new GoLocationLookup(stdName.ToArray(), (int)stdOffset, endSec + yearStart, yearStart + (365 * GoTimeCalendar.SecondsPerDay), stdIsDst);
            }
            else
            {
                result = new GoLocationLookup(dstName.ToArray(), (int)dstOffset, startSec + yearStart, endSec + yearStart, dstIsDst);
            }
        }

        return true;
    }

    private static bool TryName(ref ReadOnlySpan<byte> s, out ReadOnlySpan<byte> name)
    {
        name = default;
        if (s.IsEmpty)
        {
            return false;
        }

        if (s[0] != '<')
        {
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] is (>= (byte)'0' and <= (byte)'9') or (byte)',' or (byte)'-' or (byte)'+')
                {
                    if (i < 3)
                    {
                        return false;
                    }

                    name = s[..i];
                    s = s[i..];
                    return true;
                }
            }

            if (s.Length < 3)
            {
                return false;
            }

            name = s;
            s = default;
            return true;
        }

        int close = s.IndexOf((byte)'>');
        if (close < 0)
        {
            return false;
        }

        name = s[1..close];
        s = s[(close + 1)..];
        return true;
    }

    private static bool TryOffset(ref ReadOnlySpan<byte> s, out long offset)
    {
        offset = 0;
        if (s.IsEmpty)
        {
            return false;
        }

        bool negative = false;
        if (s[0] == '+')
        {
            s = s[1..];
        }
        else if (s[0] == '-')
        {
            s = s[1..];
            negative = true;
        }

        if (!TryNumber(ref s, 0, 24 * 7, out long hours))
        {
            return false;
        }

        long total = hours * GoTimeCalendar.SecondsPerHour;
        if (s.IsEmpty || s[0] != ':')
        {
            offset = negative ? -total : total;
            return true;
        }

        s = s[1..];
        if (!TryNumber(ref s, 0, 59, out long minutes))
        {
            return false;
        }

        total += minutes * GoTimeCalendar.SecondsPerMinute;
        if (s.IsEmpty || s[0] != ':')
        {
            offset = negative ? -total : total;
            return true;
        }

        s = s[1..];
        if (!TryNumber(ref s, 0, 59, out long seconds))
        {
            return false;
        }

        total += seconds;
        offset = negative ? -total : total;
        return true;
    }

    private static bool TryRule(ref ReadOnlySpan<byte> s, out GoLocationRule rule)
    {
        rule = default;
        if (s.IsEmpty)
        {
            return false;
        }

        GoLocationRuleKind kind;
        long day;
        long week = 0;
        long month = 0;
        if (s[0] == 'J')
        {
            s = s[1..];
            if (!TryNumber(ref s, 1, 365, out day))
            {
                return false;
            }

            kind = GoLocationRuleKind.Julian;
        }
        else if (s[0] == 'M')
        {
            s = s[1..];
            if (!TryNumber(ref s, 1, 12, out month) || s.IsEmpty || s[0] != '.')
            {
                return false;
            }

            s = s[1..];
            if (!TryNumber(ref s, 1, 5, out week) || s.IsEmpty || s[0] != '.')
            {
                return false;
            }

            s = s[1..];
            if (!TryNumber(ref s, 0, 6, out day))
            {
                return false;
            }

            kind = GoLocationRuleKind.MonthWeekDay;
        }
        else
        {
            if (!TryNumber(ref s, 0, 365, out day))
            {
                return false;
            }

            kind = GoLocationRuleKind.DayOfYear;
        }

        long time = 2 * GoTimeCalendar.SecondsPerHour;
        if (!s.IsEmpty && s[0] == '/')
        {
            s = s[1..];
            if (!TryOffset(ref s, out time))
            {
                return false;
            }
        }

        rule = new GoLocationRule(kind, day, week, month, time);
        return true;
    }

    private static bool TryNumber(ref ReadOnlySpan<byte> s, long min, long max, out long number)
    {
        number = 0;
        if (s.IsEmpty)
        {
            return false;
        }

        for (int i = 0; i < s.Length; i++)
        {
            byte c = s[i];
            if (c is < (byte)'0' or > (byte)'9')
            {
                if (i == 0 || number < min)
                {
                    number = 0;
                    return false;
                }

                s = s[i..];
                return true;
            }

            number = (number * 10) + (c - '0');
            if (number > max)
            {
                number = 0;
                return false;
            }
        }

        if (number < min)
        {
            number = 0;
            return false;
        }

        s = default;
        return true;
    }

    private static long RuleTime(long year, GoLocationRule rule, long offset)
    {
        long s = 0;
        switch (rule.Kind)
        {
            case GoLocationRuleKind.Julian:
                s = (rule.Day - 1) * GoTimeCalendar.SecondsPerDay;
                if (GoTimeCalendar.IsLeap(year) && rule.Day >= 60)
                {
                    s += GoTimeCalendar.SecondsPerDay;
                }

                break;
            case GoLocationRuleKind.DayOfYear:
                s = rule.Day * GoTimeCalendar.SecondsPerDay;
                break;
            case GoLocationRuleKind.MonthWeekDay:
                long m1 = ((rule.Month + 9) % 12) + 1;
                long yy0 = year;
                if (rule.Month <= 2)
                {
                    yy0--;
                }

                long yy1 = yy0 / 100;
                long yy2 = yy0 % 100;
                long dow = (((26 * m1) - 2) / 10 + 1 + yy2 + (yy2 / 4) + (yy1 / 4) - (2 * yy1)) % 7;
                if (dow < 0)
                {
                    dow += 7;
                }

                long d = rule.Day - dow;
                if (d < 0)
                {
                    d += 7;
                }

                for (long i = 1; i < rule.Week; i++)
                {
                    if (d + 7 >= GoTimeCalendar.DaysIn(rule.Month, year))
                    {
                        break;
                    }

                    d += 7;
                }

                d += GoTimeCalendar.DaysBefore(rule.Month);
                if (GoTimeCalendar.IsLeap(year) && rule.Month > 2)
                {
                    d++;
                }

                s = d * GoTimeCalendar.SecondsPerDay;
                break;
        }

        return unchecked(s + rule.Time - offset);
    }
}
