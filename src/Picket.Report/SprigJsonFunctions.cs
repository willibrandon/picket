using Picket.Engine;
using System.Globalization;

namespace Picket.Report;

/// <summary>
/// Ports Sprig v3.3.0's JSON functions over encoding/json's reflection
/// rules for the template value model.
/// </summary>
internal static class SprigJsonFunctions
{
    private const int StartDetectingCyclesAfter = 1000;

    /// <summary>
    /// Adds the JSON functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType str = GoType.String;
        GoType any = SprigValues.Any;
        GoType error = GoType.Error;
        SprigFunctions.Add(functions, "fromJson", SprigValues.Sig([str], any), static args => FromJson(args[0].StringBytes, must: false));
        SprigFunctions.Add(functions, "mustFromJson", SprigValues.Sig([str], any, error), static args => FromJson(args[0].StringBytes, must: true));
        SprigFunctions.Add(functions, "toJson", SprigValues.Sig([any], str), static args => ToJson(args[0], SprigJsonStyle.Compact, must: false));
        SprigFunctions.Add(functions, "mustToJson", SprigValues.Sig([any], str, error), static args => ToJson(args[0], SprigJsonStyle.Compact, must: true));
        SprigFunctions.Add(functions, "toPrettyJson", SprigValues.Sig([any], str), static args => ToJson(args[0], SprigJsonStyle.Pretty, must: false));
        SprigFunctions.Add(functions, "mustToPrettyJson", SprigValues.Sig([any], str, error), static args => ToJson(args[0], SprigJsonStyle.Pretty, must: true));
        SprigFunctions.Add(functions, "toRawJson", SprigValues.Sig([any], str), static args => ToJson(args[0], SprigJsonStyle.Raw, must: true));
        SprigFunctions.Add(functions, "mustToRawJson", SprigValues.Sig([any], str, error), static args => ToJson(args[0], SprigJsonStyle.Raw, must: true));
    }

    /// <summary>
    /// Converts a value to the node json.Marshal would encode.
    /// </summary>
    public static GoJsonNode ToNode(GoValue value)
    {
        return Encode(value, new SprigJsonEncodeState());
    }

    private static GoValue ToJson(GoValue value, SprigJsonStyle style, bool must)
    {
        GoJsonNode node = ToNode(value);
        byte[] json;
        GoJsonError? error;
        bool ok = style switch
        {
            SprigJsonStyle.Compact => GoJsonEncoder.TryMarshal(node, out json, out error),
            SprigJsonStyle.Pretty => GoJsonEncoder.TryMarshalIndent(node, [], "  "u8, out json, out error),
            _ => GoJsonEncoder.TryEncode(node, escapeHtml: false, [], [], out json, out error),
        };
        if (!ok)
        {
            if (must)
            {
                throw new GoCallException(error!.Message);
            }

            return GoValue.FromString([]);
        }

        if (style == SprigJsonStyle.Raw && json.Length > 0 && json[^1] == (byte)'\n')
        {
            json = json.AsSpan(0, json.Length - 1).ToArray();
        }

        return GoValue.FromString(json);
    }

    private static GoValue FromJson(byte[] text, bool must)
    {
        bool ok = GoJsonDecoder.TryUnmarshal(text, out GoJsonNode node, out GoJsonError? error);
        if (!ok && must)
        {
            throw new GoCallException(error!.Message);
        }

        return Decode(node);
    }

    private static GoValue Decode(GoJsonNode node)
    {
        switch (node.Kind)
        {
            case GoJsonKind.Bool:
                return GoValue.FromBool(node.BoolValue);
            case GoJsonKind.Float64:
            case GoJsonKind.Float32:
                return GoValue.FromFloat64(node.FloatValue);
            case GoJsonKind.Int64:
                return GoValue.FromFloat64(node.Int64Value);
            case GoJsonKind.UInt64:
                return GoValue.FromFloat64(node.UInt64Value);
            case GoJsonKind.String:
                return GoValue.FromString(node.Data!);
            case GoJsonKind.Array:
                var elements = new List<GoValue>(node.Elements!.Count);
                foreach (GoJsonNode element in node.Elements)
                {
                    elements.Add(Decode(element));
                }

                return SprigValues.AnyList(elements);
            case GoJsonKind.Object:
                GoMap map = GoMap.Create();
                foreach (GoJsonMember member in node.Members!)
                {
                    map.Set(GoValue.FromString(member.Key), GoValue.FromInterface(SprigValues.Any, Decode(member.Value)));
                }

                return GoValue.FromMap(SprigValues.Dict, map);
            default:
                return GoValue.Invalid;
        }
    }

    private static GoJsonNode Encode(GoValue value, SprigJsonEncodeState state)
    {
        GoStackGuard.Enter(state.Depth++);
        try
        {
            return EncodeCore(value, state);
        }
        finally
        {
            state.Depth--;
        }
    }

    private static GoJsonNode EncodeCore(GoValue value, SprigJsonEncodeState state)
    {
        if (!value.IsValid)
        {
            return GoJsonNode.Null;
        }

        GoType type = value.Type!;
        if (type.Kind != GoKind.Interface)
        {
            GoMethod? marshal = FindMethod(type, "MarshalJSON");
            if (marshal is not null)
            {
                if (type.Kind == GoKind.Pointer && value.IsNil)
                {
                    return GoJsonNode.Null;
                }

                try
                {
                    GoValue result = GoMethodCaller.Call(value, marshal, []);
                    return GoJsonNode.FromMarshalJson(type.Name, SprigValues.ByteSlice(result));
                }
                catch (GoCallException exception)
                {
                    return GoJsonNode.FromMarshalJsonError(type.Name, GitleaksText.Decode(exception.GoMessage));
                }
            }

            GoMethod? marshalText = FindMethod(type, "MarshalText");
            if (marshalText is not null)
            {
                if (type.Kind == GoKind.Pointer && value.IsNil)
                {
                    return GoJsonNode.Null;
                }

                GoValue result = GoMethodCaller.Call(value, marshalText, []);
                return GoJsonNode.FromString(SprigValues.ByteSlice(result));
            }
        }

        switch (value.Kind)
        {
            case GoKind.Bool:
                return GoJsonNode.FromBool(value.Bool);
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
                return GoJsonNode.FromInt64(value.Int);
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                return GoJsonNode.FromUInt64(value.Uint);
            case GoKind.Float32:
                return GoJsonNode.FromFloat32((float)value.Float);
            case GoKind.Float64:
                return GoJsonNode.FromFloat64(value.Float);
            case GoKind.String:
                return GoJsonNode.FromString(value.StringBytes);
            case GoKind.Interface:
                return value.IsNil ? GoJsonNode.Null : Encode(value.Elem(), state);
            case GoKind.Struct:
                return EncodeStruct(value, state);
            case GoKind.Map:
                return EncodeMap(value, state);
            case GoKind.Slice:
                if (type.Elem!.Kind == GoKind.Uint8 && FindMethod(type.Elem.PointerTo(), "MarshalJSON") is null && FindMethod(type.Elem.PointerTo(), "MarshalText") is null)
                {
                    return value.IsNil ? GoJsonNode.FromBytes(null) : GoJsonNode.FromBytes(SprigValues.ByteSlice(value));
                }

                if (value.IsNil)
                {
                    return GoJsonNode.Null;
                }

                return WithCycleCheck(value, (value.Slice.Backing, value.Slice.Offset, value.Len()), state, () => EncodeElements(value, state));
            case GoKind.Array:
                return EncodeElements(value, state);
            case GoKind.Pointer:
                if (value.IsNil)
                {
                    return GoJsonNode.Null;
                }

                return WithCycleCheck(value, value.Pointer!, state, () => Encode(value.Elem(), state));
            default:
                return GoJsonNode.FromUnsupportedType(type.Name);
        }
    }

    private static GoMethod? FindMethod(GoType type, string name)
    {
        GoMethod? method = type.MethodByName(name);
        if (method is null || method.Signature.Parameters.Length != 0 || method.Signature.Results.Length != 2)
        {
            return null;
        }

        return method;
    }

    private static GoJsonNode WithCycleCheck(GoValue value, object identity, SprigJsonEncodeState state, Func<GoJsonNode> encode)
    {
        bool tracking = state.PointerLevel++ > StartDetectingCyclesAfter;
        try
        {
            if (tracking)
            {
                if (!state.Seen.Add(identity))
                {
                    return GoJsonNode.FromUnsupportedValue("encountered a cycle via " + value.Type!.Name);
                }
            }

            try
            {
                return encode();
            }
            finally
            {
                if (tracking)
                {
                    state.Seen.Remove(identity);
                }
            }
        }
        finally
        {
            state.PointerLevel--;
        }
    }

    private static GoJsonNode EncodeElements(GoValue value, SprigJsonEncodeState state)
    {
        var elements = new GoJsonNode[value.Len()];
        for (int i = 0; i < elements.Length; i++)
        {
            elements[i] = Encode(value.Index(i), state);
            if (IsError(elements[i]))
            {
                return GoJsonNode.FromArray(elements.AsSpan(0, i + 1).ToArray());
            }
        }

        return GoJsonNode.FromArray(elements);
    }

    private static bool IsError(GoJsonNode node)
    {
        return node.Kind is GoJsonKind.Unsupported or GoJsonKind.UnsupportedValue;
    }

    private static GoJsonNode EncodeMap(GoValue value, SprigJsonEncodeState state)
    {
        GoType type = value.Type!;
        GoKind keyKind = type.Key!.Kind;
        bool textKey = FindMethod(type.Key, "MarshalText") is not null;
        if (!(keyKind is GoKind.String or GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64
            or GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr) && !textKey)
        {
            return GoJsonNode.FromUnsupportedType(type.Name);
        }

        if (value.IsNil)
        {
            return GoJsonNode.Null;
        }

        return WithCycleCheck(value, value.Map, state, () =>
        {
            var entries = new List<(byte[] Key, GoValue Value)>();
            foreach (KeyValuePair<GoValue, GoValue> entry in value.Map.Entries())
            {
                GoValue key = entry.Key;
                byte[] name = key.Kind switch
                {
                    GoKind.String => key.StringBytes,
                    GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64 => GitleaksText.GetBytes(key.Int.ToString(CultureInfo.InvariantCulture)),
                    GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr => GitleaksText.GetBytes(key.Uint.ToString(CultureInfo.InvariantCulture)),
                    _ => SprigValues.ByteSlice(GoMethodCaller.Call(key, FindMethod(type.Key, "MarshalText")!, [])),
                };
                entries.Add((name, entry.Value));
            }

            entries.Sort(static (a, b) => a.Key.AsSpan().SequenceCompareTo(b.Key));
            var members = new List<GoJsonMember>(entries.Count);
            foreach ((byte[] key, GoValue element) in entries)
            {
                GoJsonNode node = Encode(element.WithFlags(value.Flags & GoValueFlags.ReadOnly), state);
                members.Add(new GoJsonMember(key, node));
                if (IsError(node))
                {
                    break;
                }
            }

            return GoJsonNode.FromObject(members);
        });
    }

    private static GoJsonNode EncodeStruct(GoValue value, SprigJsonEncodeState state)
    {
        IReadOnlyList<GoStructField> fields = value.Type!.Fields;
        var members = new List<GoJsonMember>(fields.Count);
        if (value.Payload is not GoStruct)
        {
            return GoJsonNode.FromObject(members);
        }

        for (int i = 0; i < fields.Count; i++)
        {
            GoStructField field = fields[i];
            if (!field.IsExported)
            {
                continue;
            }

            string name = field.Name;
            bool omitEmpty = false;
            if (field.JsonTag is { } tag)
            {
                if (string.Equals(tag, "-", StringComparison.Ordinal))
                {
                    continue;
                }

                int comma = tag.IndexOf(',', StringComparison.Ordinal);
                string tagName = comma < 0 ? tag : tag[..comma];
                if (tagName.Length > 0)
                {
                    name = tagName;
                }

                omitEmpty = comma >= 0 && tag[(comma + 1)..].Split(',').Contains("omitempty");
            }

            GoValue fieldValue = value.Field(i);
            if (omitEmpty && IsEmptyValue(fieldValue))
            {
                continue;
            }

            GoJsonNode node = Encode(fieldValue, state);
            members.Add(new GoJsonMember(GitleaksText.GetBytes(name), node));
            if (IsError(node))
            {
                break;
            }
        }

        return GoJsonNode.FromObject(members);
    }

    private static bool IsEmptyValue(GoValue value)
    {
        return value.Kind switch
        {
            GoKind.Array or GoKind.Map or GoKind.Slice or GoKind.String => value.Len() == 0,
            GoKind.Bool => !value.Bool,
            GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64 => value.Int == 0,
            GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr => value.Uint == 0,
            GoKind.Float32 or GoKind.Float64 => value.Float == 0,
            GoKind.Interface or GoKind.Pointer => value.IsNil,
            _ => false,
        };
    }
}
