namespace Picket;

/// <summary>
/// Describes one flag in a Gitleaks command's pflag set.
/// </summary>
/// <param name="Name">The long name, without dashes.</param>
/// <param name="Shorthand">The one-letter shorthand, or <c>'\0'</c>.</param>
/// <param name="Kind">The value type.</param>
/// <param name="NoOptDefVal">The value used when the flag has no argument, or <see langword="null" /> when it requires
/// one. pflag gives every bool flag <c>"true"</c>.</param>
internal sealed record GitleaksFlag(string Name, char Shorthand, GitleaksFlagKind Kind, string? NoOptDefVal = null)
{
    /// <summary>
    /// Gets the flag name pflag uses in <c>invalid argument</c> errors.
    /// </summary>
    internal string ErrorName => Shorthand == '\0' ? string.Concat("--", Name) : string.Concat("-", Shorthand.ToString(), ", --", Name);
}
