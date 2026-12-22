using System.Text;

namespace Picket.Compat;

/// <summary>
/// Builds the parts of built-in rule patterns that Go's regexp parser only accepts written out.
/// </summary>
internal static class EmbeddedRulePattern
{
    /// <summary>
    /// Writes <c>(?:expression){min,max}</c> as <paramref name="min" /> copies of the expression followed by
    /// <c>max - min</c> nested optional copies, as in <c>xx(?:x(?:x)?)?</c> for <c>x{2,4}</c>.
    /// </summary>
    /// <remarks>
    /// Go rejects a counted repeat when its maximum times the maximums of the counted repeats inside it exceeds 1000
    /// (<c>repeatIsValid</c> in regexp/syntax/parse.go), so a group with a 256-character value cannot be counted to
    /// 16. The written-out form has no outer counted repeat, and it is the form Go's simplifier expands a counted repeat
    /// into before compiling (regexp/syntax/simplify.go), so it matches exactly the same text with the same greedy
    /// preferences.
    /// </remarks>
    /// <param name="expression">The repeated expression, which must not have a top-level alternation.</param>
    /// <param name="min">The minimum number of copies.</param>
    /// <param name="max">The maximum number of copies.</param>
    /// <returns>The written-out repeat.</returns>
    internal static string Repeat(string expression, int min, int max)
    {
        ArgumentException.ThrowIfNullOrEmpty(expression);
        ArgumentOutOfRangeException.ThrowIfNegative(min);
        ArgumentOutOfRangeException.ThrowIfLessThan(max, min);

        var builder = new StringBuilder((expression.Length + 5) * max);
        for (int copy = 0; copy < min; copy++)
        {
            builder.Append(expression);
        }

        for (int copy = min; copy < max; copy++)
        {
            builder.Append("(?:").Append(expression);
        }

        for (int copy = min; copy < max; copy++)
        {
            builder.Append(")?");
        }

        return builder.ToString();
    }
}
