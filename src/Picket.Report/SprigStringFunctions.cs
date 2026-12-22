using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Registers Sprig v3.3.0's string, path, encoding, URL, uuid, and semver
/// functions.
/// </summary>
internal static class SprigStringFunctions
{
    /// <summary>
    /// Adds the functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType str = GoType.String;
        GoType integer = GoType.Int;
        GoType any = SprigValues.Any;
        GoType anys = SprigValues.Anys;
        GoFuncSignature unary = SprigValues.Sig([str], str);
        GoFuncSignature binary = SprigValues.Sig([str, str], str);
        GoFuncSignature countString = SprigValues.Sig([integer, str], str);
        GoFuncSignature predicate = SprigValues.Sig([str, str], GoType.Bool);
        GoFuncSignature countOnly = SprigValues.Sig([integer], str);

        Unary(functions, "trim", unary, static value => SprigStrings.Trim(value));
        Unary(functions, "upper", unary, static value => SprigStrings.Upper(value));
        Unary(functions, "lower", unary, static value => SprigStrings.Lower(value));
        Unary(functions, "title", unary, static value => SprigStrings.Title(value));
        Unary(functions, "untitle", unary, static value => SprigStrings.Untitle(value));
        Unary(functions, "nospace", unary, static value => SprigStrings.Nospace(value));
        Unary(functions, "initials", unary, static value => SprigStrings.Initials(value));
        Unary(functions, "swapcase", unary, static value => SprigStrings.SwapCase(value));
        Unary(functions, "shuffle", unary, static value => SprigStrings.Shuffle(value));
        Unary(functions, "snakecase", unary, static value => SprigStrings.SnakeCase(value));
        Unary(functions, "camelcase", unary, static value => SprigStrings.CamelCase(value));
        Unary(functions, "kebabcase", unary, static value => SprigStrings.KebabCase(value));
        Unary(functions, "base", unary, static value => GoStringsPath.Base(value));
        Unary(functions, "dir", unary, static value => GoStringsPath.Dir(value));
        Unary(functions, "clean", unary, static value => GoStringsPath.Clean(value));
        Unary(functions, "ext", unary, static value => GoStringsPath.Ext(value));
        Unary(functions, "osBase", unary, static value => GoStringsFilepath.Base(value));
        Unary(functions, "osClean", unary, static value => GoStringsFilepath.Clean(value));
        Unary(functions, "osDir", unary, static value => GoStringsFilepath.Dir(value));
        Unary(functions, "osExt", unary, static value => GoStringsFilepath.Ext(value));
        Unary(functions, "b64enc", unary, static value => GoBase64.EncodeToString(value));
        Unary(functions, "b32enc", unary, static value => GoBase32.EncodeToString(value));
        Unary(functions, "b64dec", unary, static value => GoBase64.TryDecodeString(value, out byte[] data, out byte[]? error) ? data : error);
        Unary(functions, "b32dec", unary, static value => GoBase32.TryDecodeString(value, out byte[] data, out byte[]? error) ? data : error);
        SprigFunctions.Add(functions, "isAbs", SprigValues.Sig([str], GoType.Bool), static args => GoValue.FromBool(GoStringsPath.IsAbs(args[0].StringBytes)));
        SprigFunctions.Add(functions, "osIsAbs", SprigValues.Sig([str], GoType.Bool), static args => GoValue.FromBool(GoStringsFilepath.IsAbs(args[0].StringBytes)));

        SprigFunctions.Add(functions, "abbrev", countString, static args => Str(SprigStrings.Abbrev(args[0].Int, args[1].StringBytes)));
        SprigFunctions.Add(functions, "abbrevboth", SprigValues.Sig([integer, integer, str], str), static args => Str(SprigStrings.AbbrevBoth(args[0].Int, args[1].Int, args[2].StringBytes)));
        SprigFunctions.Add(functions, "trunc", countString, static args => Str(SprigStrings.Trunc(args[0].Int, args[1].StringBytes)));
        SprigFunctions.Add(functions, "substr", SprigValues.Sig([integer, integer, str], str), static args => Str(SprigStrings.Substr(args[0].Int, args[1].Int, args[2].StringBytes)));
        SprigFunctions.Add(functions, "repeat", countString, static args => Str(SprigStrings.Repeat(args[0].Int, args[1].StringBytes)));
        SprigFunctions.Add(functions, "trimall", binary, static args => Str(SprigStrings.TrimAll(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "trimAll", binary, static args => Str(SprigStrings.TrimAll(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "trimSuffix", binary, static args => Str(SprigStrings.TrimSuffix(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "trimPrefix", binary, static args => Str(SprigStrings.TrimPrefix(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "randAlphaNum", countOnly, static args => Str(SprigStrings.RandAlphaNum(args[0].Int)));
        SprigFunctions.Add(functions, "randAlpha", countOnly, static args => Str(SprigStrings.RandAlpha(args[0].Int)));
        SprigFunctions.Add(functions, "randAscii", countOnly, static args => Str(SprigStrings.RandAscii(args[0].Int)));
        SprigFunctions.Add(functions, "randNumeric", countOnly, static args => Str(SprigStrings.RandNumeric(args[0].Int)));
        SprigFunctions.Add(functions, "wrap", countString, static args => Str(SprigStrings.Wrap(args[0].Int, args[1].StringBytes)));
        SprigFunctions.Add(functions, "wrapWith", SprigValues.Sig([integer, str, str], str), static args => Str(SprigStrings.WrapWith(args[0].Int, args[1].StringBytes, args[2].StringBytes)));
        SprigFunctions.Add(functions, "contains", predicate, static args => GoValue.FromBool(SprigStrings.Contains(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "hasPrefix", predicate, static args => GoValue.FromBool(SprigStrings.HasPrefix(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "hasSuffix", predicate, static args => GoValue.FromBool(SprigStrings.HasSuffix(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "indent", countString, static args => Str(SprigStrings.Indent(args[0].Int, args[1].StringBytes)));
        SprigFunctions.Add(functions, "nindent", countString, static args => Str(SprigStrings.Nindent(args[0].Int, args[1].StringBytes)));
        SprigFunctions.Add(functions, "replace", SprigValues.Sig([str, str, str], str), static args => Str(SprigStrings.Replace(args[0].StringBytes, args[1].StringBytes, args[2].StringBytes)));
        SprigFunctions.Add(functions, "plural", SprigValues.Sig([str, str, integer], str), static args => Str(SprigStrings.Plural(args[0].StringBytes, args[1].StringBytes, args[2].Int)));
        SprigFunctions.Add(functions, "quote", SprigValues.Variadic([anys], str), static args => Str(Quote(args, single: false)));
        SprigFunctions.Add(functions, "squote", SprigValues.Variadic([anys], str), static args => Str(Quote(args, single: true)));
        SprigFunctions.Add(functions, "cat", SprigValues.Variadic([anys], str), static args => Str(Cat(args)));
        SprigFunctions.Add(functions, "toString", SprigValues.Sig([any], str), static args => Str(SprigValues.Strval(args[0])));
        SprigFunctions.Add(functions, "toStrings", SprigValues.Sig([any], SprigValues.Strings), static args => SprigValues.StrSlice(args[0]));
        SprigFunctions.Add(functions, "join", SprigValues.Sig([str, any], str), static args => Str(GoStrings.Join(SprigValues.ReadStrings(SprigValues.StrSlice(args[1])), args[0].StringBytes)));
        SprigFunctions.Add(functions, "split", SprigValues.Sig([str, str], SprigValues.StringMap), static args => PartsMap(SprigStrings.Split(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "splitList", SprigValues.Sig([str, str], SprigValues.Strings), static args => SprigValues.StringList(GoStrings.Split(args[1].StringBytes, args[0].StringBytes)));
        SprigFunctions.Add(functions, "splitn", SprigValues.Sig([str, integer, str], SprigValues.StringMap), static args => PartsMap(SprigStrings.SplitN(args[0].StringBytes, args[1].Int, args[2].StringBytes)));
        SprigFunctions.Add(functions, "uuidv4", SprigValues.Sig([], str), static _ => Str(SprigStrings.Uuidv4()));
        SprigFunctions.Add(functions, "semver", SprigValues.Sig([str], SprigSemverType.PointerType, GoType.Error), static args => Semver(args[0].StringBytes));
        SprigFunctions.Add(functions, "semverCompare", SprigValues.Sig([str, str], GoType.Bool, GoType.Error), static args => SemverCompare(args[0].StringBytes, args[1].StringBytes));
        SprigFunctions.Add(functions, "urlParse", SprigValues.Sig([str], SprigValues.Dict), static args => SprigUrlFunctions.Parse(args[0].StringBytes));
        SprigFunctions.Add(functions, "urlJoin", SprigValues.Sig([SprigValues.Dict], str), static args => Str(SprigUrlFunctions.Join(args[0])));
    }

    private static GoValue Str(byte[] value) => GoValue.FromString(value);

    private static void Unary(Dictionary<string, GoFunction> functions, string name, GoFuncSignature signature, Func<byte[], byte[]> body)
    {
        SprigFunctions.Add(functions, name, signature, args => GoValue.FromString(body(args[0].StringBytes)));
    }

    private static byte[] Quote(GoValue[] args, bool single)
    {
        var parts = new List<byte[]>(args.Length);
        foreach (GoValue arg in args)
        {
            if (!arg.IsValid)
            {
                continue;
            }

            parts.Add(single ? GoFmt.Sprintf("'%v'"u8, arg) : GoFmt.Sprintf("%q"u8, GoValue.FromString(SprigValues.Strval(arg))));
        }

        return GoStrings.Join(parts, " "u8);
    }

    private static byte[] Cat(GoValue[] args)
    {
        var values = new List<GoValue>(args.Length);
        foreach (GoValue arg in args)
        {
            if (arg.IsValid)
            {
                values.Add(GoValue.FromInterface(SprigValues.Any, arg));
            }
        }

        var format = new GoByteBuilder(values.Count * 3);
        for (int i = 0; i < values.Count; i++)
        {
            format.AppendAscii(i == 0 ? "%v" : " %v");
        }

        return GoFmt.Sprintf(format.AsSpan(), [.. values]);
    }

    private static GoValue PartsMap(byte[][] parts)
    {
        GoMap map = GoMap.Create();
        for (int i = 0; i < parts.Length; i++)
        {
            map.Set(GoValue.FromString(GitleaksText.GetBytes("_" + i.ToString(System.Globalization.CultureInfo.InvariantCulture))), GoValue.FromString(parts[i]));
        }

        return GoValue.FromMap(SprigValues.StringMap, map);
    }

    private static GoValue Semver(byte[] text)
    {
        SprigSemverVersion? version = SprigStrings.Semver(text, out string? error);
        if (version is null)
        {
            throw new GoCallException(error!);
        }

        return GoValue.PointerTo(SprigSemverType.FromVersion(version));
    }

    private static GoValue SemverCompare(byte[] constraint, byte[] version)
    {
        bool result = SprigStrings.SemverCompare(constraint, version, out byte[]? error);
        if (error is not null)
        {
            throw new GoCallException(error);
        }

        return GoValue.FromBool(result);
    }
}
