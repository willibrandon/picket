namespace Picket.Report;

/// <summary>
/// The kind of a POSIX TZ string transition rule.
/// </summary>
internal enum GoLocationRuleKind
{
    /// <summary><c>Jn</c>: a one-based day of the year that never counts February 29.</summary>
    Julian,

    /// <summary><c>n</c>: a zero-based day of the year that counts February 29.</summary>
    DayOfYear,

    /// <summary><c>Mm.w.d</c>: weekday <c>d</c> of week <c>w</c> of month <c>m</c>.</summary>
    MonthWeekDay,
}
