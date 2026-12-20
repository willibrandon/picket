using Picket.Engine;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Go string operations that viper and mapstructure apply to config keys and error text.
/// </summary>
internal static class GitleaksViperText
{
    /// <summary>Gets a comparer that orders strings by their UTF-8 bytes, as Go's <c>&lt;</c> on strings does.</summary>
    internal static IComparer<string> Utf8Comparer { get; } = Comparer<string>.Create(CompareUtf8);

    /// <summary>Lowercases a string as Go's <c>strings.ToLower</c> does, rune by rune with Go's Unicode tables.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The lowercased string.</returns>
    internal static string ToLower(string value)
    {
        if (Ascii.IsValid(value))
        {
            return value.ToLowerInvariant();
        }

        var builder = new StringBuilder(value.Length);
        foreach (Rune rune in value.EnumerateRunes())
        {
            builder.Append(char.ConvertFromUtf32(GoUnicode.ToLower(rune.Value)));
        }

        return builder.ToString();
    }

    /// <summary>
    /// Returns whether two strings are equal under simple Unicode case folding, as Go's <c>strings.EqualFold</c> does.
    /// </summary>
    /// <param name="left">The first string.</param>
    /// <param name="right">The second string.</param>
    /// <returns><see langword="true" /> when the strings fold to the same text.</returns>
    internal static bool EqualFold(string left, string right)
    {
        StringRuneEnumerator rightRunes = right.EnumerateRunes();
        foreach (Rune leftRune in left.EnumerateRunes())
        {
            if (!rightRunes.MoveNext())
            {
                return false;
            }

            int first = leftRune.Value;
            int second = rightRunes.Current.Value;
            if (first == second)
            {
                continue;
            }

            if (second < first)
            {
                (first, second) = (second, first);
            }

            if (second < GoUtf8.RuneSelf)
            {
                if (first is >= 'A' and <= 'Z' && second == first + 'a' - 'A')
                {
                    continue;
                }

                return false;
            }

            int folded = GoUnicode.SimpleFold(first);
            while (folded != first && folded < second)
            {
                folded = GoUnicode.SimpleFold(folded);
            }

            if (folded != second)
            {
                return false;
            }
        }

        return !rightRunes.MoveNext();
    }

    /// <summary>Compares two strings by their UTF-8 bytes.</summary>
    /// <param name="left">The first string.</param>
    /// <param name="right">The second string.</param>
    /// <returns>A negative number, zero, or a positive number.</returns>
    internal static int CompareUtf8(string? left, string? right)
    {
        if (left is null || right is null)
        {
            return left is null ? (right is null ? 0 : -1) : 1;
        }

        return Encoding.UTF8.GetBytes(left).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(right));
    }
}
