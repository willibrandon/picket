namespace Picket.Engine;

/// <summary>
/// Unicode predicates and case mappings that follow Go's <c>unicode</c> and <c>strconv</c> packages.
/// </summary>
/// <remarks>
/// The tables in <see cref="GoUnicodeTables" /> were generated from Go 1.24, which implements Unicode 15.0.0, so
/// results match Gitleaks even where .NET's Unicode version differs.
/// </remarks>
internal static class GoUnicode
{
    /// <summary>The maximum valid Unicode code point.</summary>
    internal const int MaxRune = 0x10FFFF;

    /// <summary>The Unicode replacement character.</summary>
    internal const int ReplacementChar = 0xFFFD;

    /// <summary>The maximum ASCII value.</summary>
    internal const int MaxAscii = 0x7F;

    /// <summary>The maximum Latin-1 value.</summary>
    internal const int MaxLatin1 = 0xFF;

    private const int UpperCase = 0;
    private const int LowerCase = 1;
    private const int TitleCase = 2;
    private const int UpperLower = MaxRune + 1;
    private const int CaseRangeWidth = 5;

    /// <summary>Reports whether the rune is a letter (category L).</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsLetter</c>.</returns>
    internal static bool IsLetter(int rune) => InRanges(GoUnicodeTables.LetterRanges, rune);

    /// <summary>Reports whether the rune is a decimal digit (category Nd).</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsDigit</c>.</returns>
    internal static bool IsDigit(int rune) => InRanges(GoUnicodeTables.DigitRanges, rune);

    /// <summary>Reports whether the rune is a number (category N).</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsNumber</c>.</returns>
    internal static bool IsNumber(int rune) => InRanges(GoUnicodeTables.NumberRanges, rune);

    /// <summary>Reports whether the rune is white space as Go defines it.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsSpace</c>.</returns>
    internal static bool IsSpace(int rune) => InRanges(GoUnicodeTables.SpaceRanges, rune);

    /// <summary>Reports whether the rune is an upper case letter.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsUpper</c>.</returns>
    internal static bool IsUpper(int rune) => InRanges(GoUnicodeTables.UpperRanges, rune);

    /// <summary>Reports whether the rune is a lower case letter.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsLower</c>.</returns>
    internal static bool IsLower(int rune) => InRanges(GoUnicodeTables.LowerRanges, rune);

    /// <summary>Reports whether the rune is a title case letter.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsTitle</c>.</returns>
    internal static bool IsTitle(int rune) => InRanges(GoUnicodeTables.TitleRanges, rune);

    /// <summary>Reports whether the rune is punctuation (category P).</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsPunct</c>.</returns>
    internal static bool IsPunct(int rune) => InRanges(GoUnicodeTables.PunctRanges, rune);

    /// <summary>Reports whether the rune is printable as Go's <c>unicode.IsPrint</c> defines it.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsPrint</c>.</returns>
    internal static bool IsPrint(int rune) => InRanges(GoUnicodeTables.PrintRanges, rune);

    /// <summary>Reports whether the rune is graphic as Go's <c>unicode.IsGraphic</c> defines it.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsGraphic</c>.</returns>
    internal static bool IsGraphic(int rune) => InRanges(GoUnicodeTables.GraphicRanges, rune);

    /// <summary>Reports whether the rune is a control character.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsControl</c>.</returns>
    internal static bool IsControl(int rune) => InRanges(GoUnicodeTables.ControlRanges, rune);

    /// <summary>Reports whether the rune is a mark (category M).</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsMark</c>.</returns>
    internal static bool IsMark(int rune) => InRanges(GoUnicodeTables.MarkRanges, rune);

    /// <summary>Reports whether the rune is a symbol (category S).</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>unicode.IsSymbol</c>.</returns>
    internal static bool IsSymbol(int rune) => InRanges(GoUnicodeTables.SymbolRanges, rune);

    /// <summary>Reports whether the rune is printable as Go's <c>strconv.IsPrint</c> defines it.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>strconv.IsPrint</c>.</returns>
    internal static bool IsStrconvPrint(int rune) => InRanges(GoUnicodeTables.StrconvPrintRanges, rune);

    /// <summary>Reports whether the rune is graphic as Go's <c>strconv.IsGraphic</c> defines it.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of Go's <c>strconv.IsGraphic</c>.</returns>
    internal static bool IsStrconvGraphic(int rune) => InRanges(GoUnicodeTables.StrconvGraphicRanges, rune);

    /// <summary>Maps a rune to upper case as Go's <c>unicode.ToUpper</c> does.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The upper case rune, or the rune itself.</returns>
    internal static int ToUpper(int rune)
    {
        if ((uint)rune <= MaxAscii)
        {
            return rune is >= 'a' and <= 'z' ? rune - ('a' - 'A') : rune;
        }

        return ConvertCase(UpperCase, rune);
    }

    /// <summary>Maps a rune to lower case as Go's <c>unicode.ToLower</c> does.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The lower case rune, or the rune itself.</returns>
    internal static int ToLower(int rune)
    {
        if ((uint)rune <= MaxAscii)
        {
            return rune is >= 'A' and <= 'Z' ? rune + ('a' - 'A') : rune;
        }

        return ConvertCase(LowerCase, rune);
    }

    /// <summary>Maps a rune to title case as Go's <c>unicode.ToTitle</c> does.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The title case rune, or the rune itself.</returns>
    internal static int ToTitle(int rune)
    {
        if ((uint)rune <= MaxAscii)
        {
            return rune is >= 'a' and <= 'z' ? rune - ('a' - 'A') : rune;
        }

        return ConvertCase(TitleCase, rune);
    }

    /// <summary>
    /// Returns the next rune in the rune's case-folding orbit, as Go's <c>unicode.SimpleFold</c> does.
    /// </summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The smallest rune greater than <paramref name="rune" /> that folds to it, wrapping around.</returns>
    internal static int SimpleFold(int rune)
    {
        if (rune < 0 || rune > MaxRune)
        {
            return rune;
        }

        ReadOnlySpan<int> orbit = GoUnicodeTables.FoldOrbitTable;
        int low = 0;
        int high = (orbit.Length / 2) - 1;
        while (low <= high)
        {
            int middle = low + ((high - low) / 2);
            int value = orbit[middle * 2];
            if (value == rune)
            {
                return orbit[(middle * 2) + 1];
            }

            if (value < rune)
            {
                low = middle + 1;
            }
            else
            {
                high = middle - 1;
            }
        }

        int lower = ToLower(rune);
        return lower != rune ? lower : ToUpper(rune);
    }

    private static int ConvertCase(int caseIndex, int rune)
    {
        ReadOnlySpan<int> table = GoUnicodeTables.CaseRangeTable;
        int low = 0;
        int high = (table.Length / CaseRangeWidth) - 1;
        while (low <= high)
        {
            int middle = low + ((high - low) / 2);
            int offset = middle * CaseRangeWidth;
            int rangeLow = table[offset];
            int rangeHigh = table[offset + 1];
            if (rune < rangeLow)
            {
                high = middle - 1;
                continue;
            }

            if (rune > rangeHigh)
            {
                low = middle + 1;
                continue;
            }

            int delta = table[offset + 2 + caseIndex];
            if (delta == UpperLower)
            {
                // Alternating upper and lower case pairs: even offsets are upper, odd offsets lower.
                return rangeLow + (((rune - rangeLow) & ~1) | (caseIndex & 1));
            }

            return rune + delta;
        }

        return rune;
    }

    private static bool InRanges(ReadOnlySpan<int> ranges, int rune)
    {
        if (rune < 0 || rune > MaxRune)
        {
            return false;
        }

        int low = 0;
        int high = (ranges.Length / 2) - 1;
        while (low <= high)
        {
            int middle = low + ((high - low) / 2);
            int start = ranges[middle * 2];
            int end = ranges[(middle * 2) + 1];
            if (rune < start)
            {
                high = middle - 1;
            }
            else if (rune > end)
            {
                low = middle + 1;
            }
            else
            {
                return true;
            }
        }

        return false;
    }
}
