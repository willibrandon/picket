using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Models Masterminds semver v3.3.0's Version as a Go struct with its
/// methods, so templates can print and call it as Go does.
/// </summary>
internal static class SprigSemverType
{
    static SprigSemverType()
    {
        GoType u64 = GoType.Uint64;
        GoType str = GoType.String;
        VersionType = GoType.CreateStruct(
            "semver.Version",
            new GoStructField("major", u64),
            new GoStructField("minor", u64),
            new GoStructField("patch", u64),
            new GoStructField("pre", str),
            new GoStructField("metadata", str),
            new GoStructField("original", str));
        PointerType = VersionType.PointerTo();
        GoType driverValue = GoType.CreateInterface("driver.Value");
        AddValue("String", [], [str], static (v, _) => GoValue.FromString(v.ToGoString()));
        AddPointer("Original", [], [str], static (v, _) => GoValue.FromString(v.Original()));
        AddValue("Major", [], [u64], static (v, _) => GoValue.FromUint(GoType.Uint64, v.Major()));
        AddValue("Minor", [], [u64], static (v, _) => GoValue.FromUint(GoType.Uint64, v.Minor()));
        AddValue("Patch", [], [u64], static (v, _) => GoValue.FromUint(GoType.Uint64, v.Patch()));
        AddValue("Prerelease", [], [str], static (v, _) => GoValue.FromString(v.Prerelease()));
        AddValue("Metadata", [], [str], static (v, _) => GoValue.FromString(v.Metadata()));
        AddValue("IncPatch", [], [VersionType], static (v, _) => FromVersion(v.IncPatch()));
        AddValue("IncMinor", [], [VersionType], static (v, _) => FromVersion(v.IncMinor()));
        AddValue("IncMajor", [], [VersionType], static (v, _) => FromVersion(v.IncMajor()));
        AddValue("SetPrerelease", [str], [VersionType, GoType.Error], static (v, args) => WithError(v.SetPrerelease(args[0].StringBytes, out string? error), error));
        AddValue("SetMetadata", [str], [VersionType, GoType.Error], static (v, args) => WithError(v.SetMetadata(args[0].StringBytes, out string? error), error));
        AddPointer("LessThan", [PointerType], [GoType.Bool], static (v, args) => GoValue.FromBool(v.LessThan(ToVersionOrNull(args[0]))));
        AddPointer("LessThanEqual", [PointerType], [GoType.Bool], static (v, args) => GoValue.FromBool(v.LessThanEqual(ToVersionOrNull(args[0]))));
        AddPointer("GreaterThan", [PointerType], [GoType.Bool], static (v, args) => GoValue.FromBool(v.GreaterThan(ToVersionOrNull(args[0]))));
        AddPointer("GreaterThanEqual", [PointerType], [GoType.Bool], static (v, args) => GoValue.FromBool(v.GreaterThanEqual(ToVersionOrNull(args[0]))));
        AddPointer("Equal", [PointerType], [GoType.Bool], static (v, args) => GoValue.FromBool(v.Equal(ToVersionOrNull(args[0]))));
        AddPointer("Compare", [PointerType], [GoType.Int], static (v, args) => GoValue.FromInt(v.Compare(ToVersionOrNull(args[0]))));
        AddValue("MarshalJSON", [], [SprigValues.Bytes, GoType.Error], static (v, _) => Bytes(v.MarshalJSON()));
        AddValue("MarshalText", [], [SprigValues.Bytes, GoType.Error], static (v, _) => Bytes(v.MarshalText()));
        AddValue("Value", [], [driverValue, GoType.Error], static (v, _) => GoValue.FromString(v.ToGoString()));
        VersionType.AddMethod(new GoMethod("Scan", pointerReceiver: true, new GoFuncSignature([GoType.EmptyInterface], isVariadic: false, [GoType.Error]), Scan));
        VersionType.AddMethod(new GoMethod("UnmarshalJSON", pointerReceiver: true, new GoFuncSignature([SprigValues.Bytes], isVariadic: false, [GoType.Error]), UnmarshalJson));
        VersionType.AddMethod(new GoMethod("UnmarshalText", pointerReceiver: true, new GoFuncSignature([SprigValues.Bytes], isVariadic: false, [GoType.Error]), UnmarshalText));
    }

    /// <summary>Gets the semver.Version struct type.</summary>
    public static GoType VersionType { get; }

    /// <summary>Gets the *semver.Version type.</summary>
    public static GoType PointerType { get; }

    /// <summary>
    /// Creates a semver.Version struct value.
    /// </summary>
    public static GoValue FromVersion(SprigSemverVersion version)
    {
        return GoValue.FromStruct(
            VersionType,
            GoValue.FromUint(GoType.Uint64, version.Major()),
            GoValue.FromUint(GoType.Uint64, version.Minor()),
            GoValue.FromUint(GoType.Uint64, version.Patch()),
            GoValue.FromString(version.Prerelease()),
            GoValue.FromString(version.Metadata()),
            GoValue.FromString(version.Original()));
    }

    /// <summary>
    /// Reads a semver.Version struct value.
    /// </summary>
    public static SprigSemverVersion ToVersion(GoValue value)
    {
        GoStruct holder = value.Struct!;
        return SprigSemverVersion.FromFields(
            holder.Fields[0].Uint,
            holder.Fields[1].Uint,
            holder.Fields[2].Uint,
            holder.Fields[3].StringBytes,
            holder.Fields[4].StringBytes,
            holder.Fields[5].StringBytes);
    }

    private static SprigSemverVersion? ToVersionOrNull(GoValue pointer)
    {
        return pointer.IsNil ? null : ToVersion(pointer.Elem());
    }

    private static GoValue Bytes(byte[] value)
    {
        var elements = new GoValue[value.Length];
        for (int i = 0; i < value.Length; i++)
        {
            elements[i] = GoValue.FromUint(GoType.Uint8, value[i]);
        }

        return GoValue.FromSlice(SprigValues.Bytes, GoSlice.Create(elements));
    }

    private static GoValue WithError(SprigSemverVersion version, string? error)
    {
        if (error is not null)
        {
            throw new GoCallException(error);
        }

        return FromVersion(version);
    }

    private static GoValue Scan(GoValue receiver, GoValue[] args)
    {
        GoValue argument = args[0].ToInterface();
        byte[] text = ReferenceEquals(argument.Type, GoType.String) ? argument.StringBytes : [];
        return Assign(receiver, text);
    }

    private static GoValue UnmarshalText(GoValue receiver, GoValue[] args)
    {
        return Assign(receiver, SprigValues.ByteSlice(args[0]));
    }

    // semver's UnmarshalJSON runs json.Unmarshal into a string, then NewVersion.
    private static GoValue UnmarshalJson(GoValue receiver, GoValue[] args)
    {
        ReadOnlySpan<byte> data = SprigValues.ByteSlice(args[0]);
        GoJsonError? syntaxError = GoJsonScanner.CheckValid(data);
        if (syntaxError is not null)
        {
            return Error(syntaxError.Message);
        }

        int start = 0;
        int end = data.Length;
        while (GoJsonScanner.IsSpace(data[start]))
        {
            start++;
        }

        while (GoJsonScanner.IsSpace(data[end - 1]))
        {
            end--;
        }

        ReadOnlySpan<byte> literal = data[start..end];
        string? kind = literal[0] switch
        {
            (byte)'"' or (byte)'n' => null,
            (byte)'t' or (byte)'f' => "bool",
            (byte)'{' => "object",
            (byte)'[' => "array",
            _ => "number",
        };
        if (kind is not null)
        {
            return Error(string.Concat("json: cannot unmarshal ", kind, " into Go value of type string"));
        }

        // A JSON null leaves the string empty.
        return Assign(receiver, literal[0] == (byte)'"' ? GoJsonDecoder.Unquote(literal) : []);
    }

    private static GoValue Error(string message)
    {
        return GoValue.FromInterface(GoType.Error, GoErrors.New(GitleaksText.GetBytes(message)));
    }

    private static GoValue Assign(GoValue receiver, byte[] text)
    {
        SprigSemverVersion? parsed = SprigSemverVersion.NewVersion(text, out string? error);
        if (parsed is null)
        {
            return Error(error!);
        }

        if (receiver.IsNil)
        {
            throw new GoCallException(GoMethodCaller.NilDereference);
        }

        receiver.Pointer!.Assign(FromVersion(parsed));
        return GoErrors.Nil;
    }

    private static void AddValue(string name, GoType[] parameters, GoType[] results, Func<SprigSemverVersion, GoValue[], GoValue> body)
    {
        VersionType.AddMethod(new GoMethod(name, pointerReceiver: false, new GoFuncSignature(parameters, isVariadic: false, results), (receiver, args) => body(ToVersion(receiver), args)));
    }

    private static void AddPointer(string name, GoType[] parameters, GoType[] results, Func<SprigSemverVersion, GoValue[], GoValue> body)
    {
        VersionType.AddMethod(new GoMethod(
            name,
            pointerReceiver: true,
            new GoFuncSignature(parameters, isVariadic: false, results),
            (receiver, args) => receiver.IsNil ? throw new GoCallException(GoMethodCaller.NilDereference) : body(ToVersion(receiver.Elem()), args)));
    }
}
