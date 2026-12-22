namespace Picket.Report;

/// <summary>
/// A POSIX TZ string transition rule, as Go's <c>tzsetRule</c> parses it.
/// </summary>
/// <param name="Kind">The rule kind.</param>
/// <param name="Day">The day, whose meaning depends on <paramref name="Kind" />.</param>
/// <param name="Week">The week for <see cref="GoLocationRuleKind.MonthWeekDay" />.</param>
/// <param name="Month">The month for <see cref="GoLocationRuleKind.MonthWeekDay" />.</param>
/// <param name="Time">The local transition time in seconds.</param>
internal readonly record struct GoLocationRule(GoLocationRuleKind Kind, long Day, long Week, long Month, long Time);
