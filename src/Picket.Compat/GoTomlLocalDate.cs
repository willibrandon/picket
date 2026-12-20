using System.Globalization;

namespace Picket.Compat;

/// <summary>
/// A TOML local date, as go-toml v2's <c>toml.LocalDate</c> holds it.
/// </summary>
/// <param name="Year">The year, 0 through 9999.</param>
/// <param name="Month">The month, 1 through 12.</param>
/// <param name="Day">The day of the month.</param>
internal readonly record struct GoTomlLocalDate(int Year, int Month, int Day)
{
    /// <summary>Returns the text go-toml's <c>LocalDate.String</c> returns, such as <c>1979-05-27</c>.</summary>
    /// <returns>The date text.</returns>
    public override string ToString()
    {
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{Year:D4}-{Month:D2}-{Day:D2}");
    }
}
