using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Registers Sprig v3.3.0's regex functions (regex.go), which call Go's <c>regexp</c> package through
/// <see cref="GoRegexp" />.
/// </summary>
internal static class SprigRegexFunctions
{
    /// <summary>
    /// Adds the regex functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType str = GoType.String;
        GoType integer = GoType.Int;
        GoType strings = SprigValues.Strings;
        SprigFunctions.Add(functions, "regexMatch", SprigValues.Sig([str, str], GoType.Bool), static args =>
            GoValue.FromBool(GoRegexp.MatchString(args[0].StringBytes, args[1].StringBytes, out _)));
        SprigFunctions.Add(functions, "mustRegexMatch", SprigValues.Sig([str, str], GoType.Bool, GoType.Error), static args =>
        {
            bool matched = GoRegexp.MatchString(args[0].StringBytes, args[1].StringBytes, out GoRegexpSyntaxError? error);
            return error is null ? GoValue.FromBool(matched) : throw new GoCallException(error.GetMessageBytes());
        });
        SprigFunctions.Add(functions, "regexFindAll", SprigValues.Sig([str, str, integer], strings), static args =>
            Strings(MustCompile(args[0]).FindAllString(args[1].StringBytes, ClampCount(args[2].Int))));
        SprigFunctions.Add(functions, "mustRegexFindAll", SprigValues.Sig([str, str, integer], strings, GoType.Error), static args =>
            Strings(Compile(args[0]).FindAllString(args[1].StringBytes, ClampCount(args[2].Int))));
        SprigFunctions.Add(functions, "regexFind", SprigValues.Sig([str, str], str), static args =>
            GoValue.FromString(MustCompile(args[0]).FindString(args[1].StringBytes)));
        SprigFunctions.Add(functions, "mustRegexFind", SprigValues.Sig([str, str], str, GoType.Error), static args =>
            GoValue.FromString(Compile(args[0]).FindString(args[1].StringBytes)));
        SprigFunctions.Add(functions, "regexReplaceAll", SprigValues.Sig([str, str, str], str), static args =>
            GoValue.FromString(MustCompile(args[0]).ReplaceAllString(args[1].StringBytes, args[2].StringBytes)));
        SprigFunctions.Add(functions, "mustRegexReplaceAll", SprigValues.Sig([str, str, str], str, GoType.Error), static args =>
            GoValue.FromString(Compile(args[0]).ReplaceAllString(args[1].StringBytes, args[2].StringBytes)));
        SprigFunctions.Add(functions, "regexReplaceAllLiteral", SprigValues.Sig([str, str, str], str), static args =>
            GoValue.FromString(MustCompile(args[0]).ReplaceAllLiteralString(args[1].StringBytes, args[2].StringBytes)));
        SprigFunctions.Add(functions, "mustRegexReplaceAllLiteral", SprigValues.Sig([str, str, str], str, GoType.Error), static args =>
            GoValue.FromString(Compile(args[0]).ReplaceAllLiteralString(args[1].StringBytes, args[2].StringBytes)));
        SprigFunctions.Add(functions, "regexSplit", SprigValues.Sig([str, str, integer], strings), static args =>
            Strings(MustCompile(args[0]).Split(args[1].StringBytes, ClampCount(args[2].Int))));
        SprigFunctions.Add(functions, "mustRegexSplit", SprigValues.Sig([str, str, integer], strings, GoType.Error), static args =>
            Strings(Compile(args[0]).Split(args[1].StringBytes, ClampCount(args[2].Int))));
        SprigFunctions.Add(functions, "regexQuoteMeta", SprigValues.Sig([str], str), static args =>
            GoValue.FromString(GoRegexp.QuoteMeta(args[0].StringBytes)));
    }

    private static GoRegexp MustCompile(GoValue pattern)
    {
        // regexp.MustCompile panics; text/template reports the panic value as the call error.
        return GoRegexp.Compile(pattern.StringBytes, out GoRegexpSyntaxError? error)
            ?? throw new SprigGoPanicException(error!.PanicMessage);
    }

    private static GoRegexp Compile(GoValue pattern)
    {
        return GoRegexp.Compile(pattern.StringBytes, out GoRegexpSyntaxError? error)
            ?? throw new GoCallException(error!.GetMessageBytes());
    }

    private static int ClampCount(long count)
    {
        // Go's int is 64-bit; any count beyond the input length behaves as "all", like a negative count does not.
        return (int)Math.Clamp(count, int.MinValue, int.MaxValue);
    }

    private static GoValue Strings(byte[][]? values)
    {
        if (values is null)
        {
            return GoValue.Zero(SprigValues.Strings);
        }

        var elements = new GoValue[values.Length];
        for (int i = 0; i < values.Length; i++)
        {
            elements[i] = GoValue.FromString(values[i]);
        }

        return GoValue.FromSlice(SprigValues.Strings, GoSlice.Create(elements));
    }
}
