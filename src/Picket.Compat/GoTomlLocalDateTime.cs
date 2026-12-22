namespace Picket.Compat;

/// <summary>
/// A TOML local date-time, as go-toml v2's <c>toml.LocalDateTime</c> holds it.
/// </summary>
/// <param name="Date">The date.</param>
/// <param name="Time">The time of day; its second may be 60, because go-toml does not normalize local values.</param>
internal readonly record struct GoTomlLocalDateTime(GoTomlLocalDate Date, GoTomlLocalTime Time)
{
    /// <summary>Returns the text go-toml's <c>LocalDateTime.String</c> returns, such as <c>1979-05-27T07:32:00</c>.</summary>
    /// <returns>The date-time text.</returns>
    public override string ToString()
    {
        return string.Concat(Date.ToString(), "T", Time.ToString());
    }
}
