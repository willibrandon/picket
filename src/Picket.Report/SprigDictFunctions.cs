
namespace Picket.Report;

/// <summary>
/// Ports Sprig v3.3.0's dict.go functions.
/// </summary>
internal static class SprigDictFunctions
{
    /// <summary>
    /// Adds the dict functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType any = SprigValues.Any;
        GoType dict = SprigValues.Dict;
        GoType str = GoType.String;
        SprigFunctions.Add(functions, "get", SprigValues.Sig([dict, str], any), static args => Get(args[0], args[1]));
        SprigFunctions.Add(functions, "set", SprigValues.Sig([dict, str, any], dict), static args => Set(args[0], args[1], args[2]));
        SprigFunctions.Add(functions, "unset", SprigValues.Sig([dict, str], dict), static args => Unset(args[0], args[1]));
        SprigFunctions.Add(functions, "hasKey", SprigValues.Sig([dict, str], GoType.Bool), static args => GoValue.FromBool(args[0].Map.TryGetValue(args[1], out _)));
        SprigFunctions.Add(functions, "pluck", SprigValues.Variadic([str, SprigValues.Dicts], SprigValues.Anys), static args => Pluck(args[0], args[1..]));
        SprigFunctions.Add(functions, "keys", SprigValues.Variadic([SprigValues.Dicts], SprigValues.Strings), static args => Keys(args));
        SprigFunctions.Add(functions, "pick", SprigValues.Variadic([dict, SprigValues.Strings], dict), static args => Pick(args[0], args[1..], omit: false));
        SprigFunctions.Add(functions, "omit", SprigValues.Variadic([dict, SprigValues.Strings], dict), static args => Pick(args[0], args[1..], omit: true));
        SprigFunctions.Add(functions, "dict", SprigValues.Variadic([SprigValues.Anys], dict), static args => Dict(args));
        SprigFunctions.Add(functions, "merge", SprigValues.Variadic([dict, SprigValues.Dicts], any), static args => Merge(args, overwrite: false, must: false));
        SprigFunctions.Add(functions, "mustMerge", SprigValues.Variadic([dict, SprigValues.Dicts], any, GoType.Error), static args => Merge(args, overwrite: false, must: true));
        SprigFunctions.Add(functions, "mergeOverwrite", SprigValues.Variadic([dict, SprigValues.Dicts], any), static args => Merge(args, overwrite: true, must: false));
        SprigFunctions.Add(functions, "mustMergeOverwrite", SprigValues.Variadic([dict, SprigValues.Dicts], any, GoType.Error), static args => Merge(args, overwrite: true, must: true));
        SprigFunctions.Add(functions, "values", SprigValues.Sig([dict], SprigValues.Anys), static args => Values(args[0]));
        SprigFunctions.Add(functions, "deepCopy", SprigValues.Sig([any], any), static args => GoCopyStructure.Copy(args[0]));
        SprigFunctions.Add(functions, "mustDeepCopy", SprigValues.Sig([any], any, GoType.Error), static args => GoCopyStructure.Copy(args[0]));
        SprigFunctions.Add(functions, "dig", SprigValues.Variadic([SprigValues.Anys], any, GoType.Error), Dig);
    }

    private static GoValue Wrap(GoValue value) => GoValue.FromInterface(SprigValues.Any, value);

    private static GoValue Get(GoValue map, GoValue key)
    {
        return map.Map.TryGetValue(key, out GoValue value) ? value.ToInterface() : GoValue.FromString([]);
    }

    private static GoValue Set(GoValue map, GoValue key, GoValue value)
    {
        map.Map.Set(key, Wrap(value));
        return map;
    }

    private static GoValue Unset(GoValue map, GoValue key)
    {
        if (!map.Map.IsNil)
        {
            map.Map.Delete(key);
        }

        return map;
    }

    private static GoValue Pluck(GoValue key, GoValue[] maps)
    {
        var result = new List<GoValue>();
        foreach (GoValue map in maps)
        {
            if (map.Map.TryGetValue(key, out GoValue value))
            {
                result.Add(value.ToInterface());
            }
        }

        return SprigValues.AnyList(result);
    }

    private static GoValue Keys(GoValue[] maps)
    {
        var result = new List<byte[]>();
        foreach (GoValue map in maps)
        {
            foreach (KeyValuePair<GoValue, GoValue> entry in map.Map.Entries())
            {
                result.Add(entry.Key.StringBytes);
            }
        }

        return SprigValues.StringList(result);
    }

    private static GoValue Pick(GoValue map, GoValue[] keys, bool omit)
    {
        GoMap result = GoMap.Create();
        if (omit)
        {
            var omitted = new HashSet<GoValue>(GoValueKeyComparer.Instance);
            foreach (GoValue key in keys)
            {
                omitted.Add(key.StripFlags());
            }

            foreach (KeyValuePair<GoValue, GoValue> entry in map.Map.Entries())
            {
                if (!omitted.Contains(entry.Key))
                {
                    result.Set(entry.Key, entry.Value);
                }
            }
        }
        else
        {
            foreach (GoValue key in keys)
            {
                if (map.Map.TryGetValue(key, out GoValue value))
                {
                    result.Set(key, value);
                }
            }
        }

        return GoValue.FromMap(SprigValues.Dict, result);
    }

    private static GoValue Dict(GoValue[] args)
    {
        GoMap result = GoMap.Create();
        for (int i = 0; i < args.Length; i += 2)
        {
            GoValue key = GoValue.FromString(SprigValues.Strval(args[i]));
            result.Set(key, i + 1 >= args.Length ? Wrap(GoValue.FromString([])) : Wrap(args[i + 1]));
        }

        return GoValue.FromMap(SprigValues.Dict, result);
    }

    private static GoValue Merge(GoValue[] args, bool overwrite, bool must)
    {
        GoValue dst = args[0];
        for (int i = 1; i < args.Length; i++)
        {
            byte[]? error = GoMergo.Merge(ref dst, args[i], overwrite);
            if (error is not null)
            {
                if (must)
                {
                    throw new GoCallException(error);
                }

                return GoValue.FromString([]);
            }
        }

        return dst;
    }

    private static GoValue Values(GoValue map)
    {
        var result = new List<GoValue>();
        foreach (KeyValuePair<GoValue, GoValue> entry in map.Map.Entries())
        {
            result.Add(entry.Value.ToInterface());
        }

        return SprigValues.AnyList(result);
    }

    private static GoValue Dig(GoValue[] args)
    {
        if (args.Length < 3)
        {
            throw new GoCallException("dig needs at least three arguments");
        }

        GoValue map = SprigValues.AssertDict(args[^1]);
        GoValue fallback = args[^2];
        var keys = new byte[args.Length - 2][];
        for (int i = 0; i < keys.Length; i++)
        {
            keys[i] = SprigValues.AssertString(args[i]);
        }

        for (int i = 0; ; i++)
        {
            if (!map.Map.TryGetValue(GoValue.FromString(keys[i]), out GoValue step))
            {
                return fallback;
            }

            if (i == keys.Length - 1)
            {
                return step.ToInterface();
            }

            map = SprigValues.AssertDict(step.ToInterface());
        }
    }
}
