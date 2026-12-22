namespace Picket.Report;

/// <summary>
/// Ports Sprig v3.3.0's defaults.go and reflect.go functions, plus fail and
/// hello.
/// </summary>
internal static class SprigDefaultFunctions
{
    /// <summary>
    /// Adds the functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType any = SprigValues.Any;
        GoType anys = SprigValues.Anys;
        GoType str = GoType.String;
        GoType boolean = GoType.Bool;
        SprigFunctions.Add(functions, "hello", SprigValues.Sig([], str), static _ => GoValue.FromString("Hello!"u8.ToArray()));
        SprigFunctions.Add(functions, "default", SprigValues.Variadic([any, anys], any), static args => args.Length == 1 || SprigValues.Empty(args[1]) ? args[0] : args[1]);
        SprigFunctions.Add(functions, "empty", SprigValues.Sig([any], boolean), static args => GoValue.FromBool(SprigValues.Empty(args[0])));
        SprigFunctions.Add(functions, "coalesce", SprigValues.Variadic([anys], any), static args => Coalesce(args));
        SprigFunctions.Add(functions, "all", SprigValues.Variadic([anys], boolean), static args => GoValue.FromBool(Array.TrueForAll(args, static value => !SprigValues.Empty(value))));
        SprigFunctions.Add(functions, "any", SprigValues.Variadic([anys], boolean), static args => GoValue.FromBool(Array.Exists(args, static value => !SprigValues.Empty(value))));
        SprigFunctions.Add(functions, "ternary", SprigValues.Sig([any, any, boolean], any), static args => args[2].Bool ? args[0] : args[1]);
        SprigFunctions.Add(functions, "typeOf", SprigValues.Sig([any], str), static args => GoValue.FromString(TypeOf(args[0])));
        SprigFunctions.Add(functions, "typeIs", SprigValues.Sig([str, any], boolean), static args => GoValue.FromBool(args[0].StringBytes.AsSpan().SequenceEqual(TypeOf(args[1]))));
        SprigFunctions.Add(functions, "typeIsLike", SprigValues.Sig([str, any], boolean), static args => GoValue.FromBool(TypeIsLike(args[0].StringBytes, args[1])));
        SprigFunctions.Add(functions, "kindOf", SprigValues.Sig([any], str), static args => GoValue.FromString(KindOf(args[0])));
        SprigFunctions.Add(functions, "kindIs", SprigValues.Sig([str, any], boolean), static args => GoValue.FromBool(string.Equals(Picket.Engine.GitleaksText.Decode(args[0].StringBytes), KindOf(args[1]), StringComparison.Ordinal)));
        SprigFunctions.Add(functions, "deepEqual", SprigValues.Sig([any, any], boolean), static args => GoValue.FromBool(GoValueEquality.DeepEqual(args[0], args[1])));
        SprigFunctions.Add(functions, "fail", SprigValues.Sig([str], str, GoType.Error), static args => throw new GoCallException(args[0].StringBytes));
    }

    private static GoValue Coalesce(GoValue[] args)
    {
        foreach (GoValue value in args)
        {
            if (!SprigValues.Empty(value))
            {
                return value;
            }
        }

        return GoValue.Invalid;
    }

    private static byte[] TypeOf(GoValue value)
    {
        return GoFmt.Sprintf("%T"u8, value);
    }

    private static bool TypeIsLike(byte[] target, GoValue value)
    {
        byte[] type = TypeOf(value);
        if (target.AsSpan().SequenceEqual(type))
        {
            return true;
        }

        return type.Length == target.Length + 1 && type[0] == (byte)'*' && type.AsSpan(1).SequenceEqual(target);
    }

    private static string KindOf(GoValue value)
    {
        return value.IsValid ? GoType.KindToString(value.Kind) : "invalid";
    }
}
