using System.Globalization;

namespace Picket.Compat;

/// <summary>
/// A TOML local time, as go-toml v2's <c>toml.LocalTime</c> holds it.
/// </summary>
/// <param name="Hour">The hour, 0 through 23.</param>
/// <param name="Minute">The minute, 0 through 59.</param>
/// <param name="Second">The second, 0 through 60.</param>
/// <param name="Nanosecond">The fraction of the second in nanoseconds.</param>
/// <param name="Precision">The number of fraction digits written, at most 9.</param>
internal readonly record struct GoTomlLocalTime(int Hour, int Minute, int Second, int Nanosecond, int Precision)
{
    /// <summary>Returns the text go-toml's <c>LocalTime.String</c> returns, such as <c>07:32:00.999</c>.</summary>
    /// <returns>The time text.</returns>
    public override string ToString()
    {
        string text = string.Create(CultureInfo.InvariantCulture, $"{Hour:D2}:{Minute:D2}:{Second:D2}");
        string fraction = string.Create(CultureInfo.InvariantCulture, $".{Nanosecond:D9}");
        if (Precision > 0)
        {
            return string.Concat(text, fraction.AsSpan(0, Precision + 1));
        }

        if (Nanosecond > 0)
        {
            return string.Concat(text, fraction.Trim('0'));
        }

        return text;
    }
}
