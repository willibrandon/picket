namespace Picket.Report;

/// <summary>
/// Models Go's time.Time, time.Duration, time.Month, time.Weekday, and
/// *time.Location as Go values with their template-callable methods.
/// </summary>
internal static class SprigTimeType
{
    private static readonly Dictionary<GoLocation, GoValue> s_locationPointers = new(ReferenceEqualityComparer.Instance);
    private static readonly Lock s_gate = new();

    static SprigTimeType()
    {
        LocationType = GoType.CreateStruct("time.Location");
        LocationPointerType = LocationType.PointerTo();
        DurationType = GoType.CreateNamed("time.Duration", GoKind.Int64);
        MonthType = GoType.CreateNamed("time.Month", GoKind.Int);
        WeekdayType = GoType.CreateNamed("time.Weekday", GoKind.Int);
        TimeType = GoType.CreateStruct(
            "time.Time",
            new GoStructField("wall", GoType.Uint64),
            new GoStructField("ext", GoType.Int64),
            new GoStructField("loc", LocationPointerType));
        GoOpaqueZero.Register(LocationType, static () => GoValue.FromOpaque(LocationType, GoLocation.FixedZone([], 0)));

        GoType str = GoType.String;
        GoType integer = GoType.Int;
        GoType i64 = GoType.Int64;
        GoType f64 = GoType.Float64;
        GoType boolean = GoType.Bool;
        GoType bytes = SprigValues.Bytes;
        GoType error = GoType.Error;
        GoType time = TimeType;

        LocationType.AddMethod(new GoMethod("String", pointerReceiver: true, new GoFuncSignature([], isVariadic: false, [str]), static (receiver, _) => GoValue.FromString(GoLocation.String(LocationOf(receiver)))));
        MonthType.AddMethod(new GoMethod("String", pointerReceiver: false, new GoFuncSignature([], isVariadic: false, [str]), static (receiver, _) => GoValue.FromString(GoTimeNames.MonthString(receiver.Int))));
        WeekdayType.AddMethod(new GoMethod("String", pointerReceiver: false, new GoFuncSignature([], isVariadic: false, [str]), static (receiver, _) => GoValue.FromString(GoTimeNames.WeekdayString(receiver.Int))));

        AddDuration("String", [], [str], static (d, _) => GoValue.FromString(GoDuration.String(d)));
        AddDuration("Hours", [], [f64], static (d, _) => GoValue.FromFloat64(GoDuration.Hours(d)));
        AddDuration("Minutes", [], [f64], static (d, _) => GoValue.FromFloat64(GoDuration.Minutes(d)));
        AddDuration("Seconds", [], [f64], static (d, _) => GoValue.FromFloat64(GoDuration.Seconds(d)));
        AddDuration("Milliseconds", [], [i64], static (d, _) => GoValue.FromInt(GoType.Int64, GoDuration.Milliseconds(d)));
        AddDuration("Microseconds", [], [i64], static (d, _) => GoValue.FromInt(GoType.Int64, GoDuration.Microseconds(d)));
        AddDuration("Nanoseconds", [], [i64], static (d, _) => GoValue.FromInt(GoType.Int64, GoDuration.Nanoseconds(d)));
        AddDuration("Round", [DurationType], [DurationType], static (d, args) => Duration(GoDuration.Round(d, args[0].Int)));
        AddDuration("Truncate", [DurationType], [DurationType], static (d, args) => Duration(GoDuration.Truncate(d, args[0].Int)));
        AddDuration("Abs", [], [DurationType], static (d, _) => Duration(GoDuration.Abs(d)));

        AddTime("String", [], [str], static (t, _) => GoValue.FromString(t.String()));
        AddTime("GoString", [], [str], static (t, _) => GoValue.FromString(t.GoString()));
        AddTime("Format", [str], [str], static (t, args) => GoValue.FromString(t.Format(args[0].StringBytes)));
        AddTime("AppendFormat", [bytes, str], [bytes], static (t, args) => Bytes(t.AppendFormat(SprigValues.ByteSlice(args[0]), args[1].StringBytes)));
        AddTime("Year", [], [integer], static (t, _) => GoValue.FromInt(t.Year()));
        AddTime("Month", [], [MonthType], static (t, _) => GoValue.FromInt(MonthType, t.Month()));
        AddTime("Day", [], [integer], static (t, _) => GoValue.FromInt(t.Day()));
        AddTime("Weekday", [], [WeekdayType], static (t, _) => GoValue.FromInt(WeekdayType, t.Weekday()));
        AddTime("YearDay", [], [integer], static (t, _) => GoValue.FromInt(t.YearDay()));
        AddTime("Hour", [], [integer], static (t, _) => GoValue.FromInt(t.Hour()));
        AddTime("Minute", [], [integer], static (t, _) => GoValue.FromInt(t.Minute()));
        AddTime("Second", [], [integer], static (t, _) => GoValue.FromInt(t.Second()));
        AddTime("Nanosecond", [], [integer], static (t, _) => GoValue.FromInt(t.Nanosecond()));
        AddTime("Unix", [], [i64], static (t, _) => GoValue.FromInt(GoType.Int64, t.Unix()));
        AddTime("UnixMilli", [], [i64], static (t, _) => GoValue.FromInt(GoType.Int64, t.UnixMilli()));
        AddTime("UnixMicro", [], [i64], static (t, _) => GoValue.FromInt(GoType.Int64, t.UnixMicro()));
        AddTime("UnixNano", [], [i64], static (t, _) => GoValue.FromInt(GoType.Int64, t.UnixNano()));
        AddTime("UTC", [], [time], static (t, _) => FromTime(t.UTC()));
        AddTime("Local", [], [time], static (t, _) => FromTime(t.Local()));
        AddTime("In", [LocationPointerType], [time], static (t, args) => FromTime(t.In(LocationOrNull(args[0]))));
        AddTime("Location", [], [LocationPointerType], static (t, _) => LocationPointer(t.Location()));
        AddTime("Add", [DurationType], [time], static (t, args) => FromTime(t.Add(args[0].Int)));
        AddTime("AddDate", [integer, integer, integer], [time], static (t, args) => FromTime(t.AddDate(args[0].Int, args[1].Int, args[2].Int)));
        AddTime("Sub", [time], [DurationType], static (t, args) => Duration(t.Sub(ToTime(args[0]))));
        AddTime("Truncate", [DurationType], [time], static (t, args) => FromTime(t.Truncate(args[0].Int)));
        AddTime("Round", [DurationType], [time], static (t, args) => FromTime(t.Round(args[0].Int)));
        AddTime("After", [time], [boolean], static (t, args) => GoValue.FromBool(t.After(ToTime(args[0]))));
        AddTime("Before", [time], [boolean], static (t, args) => GoValue.FromBool(t.Before(ToTime(args[0]))));
        AddTime("Equal", [time], [boolean], static (t, args) => GoValue.FromBool(t.Equal(ToTime(args[0]))));
        AddTime("Compare", [time], [integer], static (t, args) => GoValue.FromInt(t.Compare(ToTime(args[0]))));
        AddTime("IsZero", [], [boolean], static (t, _) => GoValue.FromBool(t.IsZero()));
        AddTime("IsDST", [], [boolean], static (t, _) => GoValue.FromBool(t.IsDST()));
        AddTime("Date", [], [integer, MonthType, integer], static (_, _) => throw new InvalidOperationException("unreachable"));
        AddTime("Clock", [], [integer, integer, integer], static (_, _) => throw new InvalidOperationException("unreachable"));
        AddTime("Zone", [], [str, integer], static (_, _) => throw new InvalidOperationException("unreachable"));
        AddTime("ZoneBounds", [], [time, time], static (_, _) => throw new InvalidOperationException("unreachable"));
        AddTime("ISOWeek", [], [integer, integer], static (_, _) => throw new InvalidOperationException("unreachable"));
        AddTime("MarshalJSON", [], [bytes, error], static (t, _) => Marshal(t.TryMarshalJson(out byte[]? result, out byte[]? message), result, message));
        AddTime("MarshalText", [], [bytes, error], static (t, _) => Marshal(t.TryMarshalText(out byte[]? result, out byte[]? message), result, message));
        AddTime("MarshalBinary", [], [bytes, error], static (t, _) => Marshal(t.TryMarshalBinary(out byte[]? result, out byte[]? message), result, message));
        AddTime("GobEncode", [], [bytes, error], static (t, _) => Marshal(t.TryMarshalBinary(out byte[]? result, out byte[]? message), result, message));
        AddTime("AppendText", [bytes], [bytes, error], static (t, args) => Marshal(t.TryAppendText(SprigValues.ByteSlice(args[0]), out byte[]? result, out byte[]? message), result, message));
        AddTime("AppendBinary", [bytes], [bytes, error], static (t, args) => Marshal(t.TryAppendBinary(SprigValues.ByteSlice(args[0]), out byte[]? result, out byte[]? message), result, message));
    }

    /// <summary>Gets the time.Time struct type.</summary>
    public static GoType TimeType { get; }

    /// <summary>Gets the time.Duration type.</summary>
    public static GoType DurationType { get; }

    /// <summary>Gets the time.Month type.</summary>
    public static GoType MonthType { get; }

    /// <summary>Gets the time.Weekday type.</summary>
    public static GoType WeekdayType { get; }

    /// <summary>Gets the time.Location struct type.</summary>
    public static GoType LocationType { get; }

    /// <summary>Gets the *time.Location type.</summary>
    public static GoType LocationPointerType { get; }

    /// <summary>
    /// Creates a time.Time value.
    /// </summary>
    public static GoValue FromTime(GoTime time)
    {
        GoLocation? location = time.RawLocation;
        return GoValue.FromStruct(
            TimeType,
            GoValue.FromUint(GoType.Uint64, time.Wall),
            GoValue.FromInt(GoType.Int64, time.Ext),
            location is null ? GoValue.Zero(LocationPointerType) : LocationPointer(location));
    }

    /// <summary>
    /// Reads a time.Time value.
    /// </summary>
    public static GoTime ToTime(GoValue value)
    {
        GoStruct holder = value.Struct!;
        return GoTime.FromEncoding(holder.Fields[0].Uint, holder.Fields[1].Int, LocationOrNull(holder.Fields[2]));
    }

    /// <summary>
    /// Creates a time.Duration value.
    /// </summary>
    public static GoValue Duration(long nanoseconds) => GoValue.FromInt(DurationType, nanoseconds);

    /// <summary>
    /// Gets the one *time.Location value for a location, so pointer
    /// comparisons behave as in Go.
    /// </summary>
    public static GoValue LocationPointer(GoLocation location)
    {
        lock (s_gate)
        {
            if (!s_locationPointers.TryGetValue(location, out GoValue pointer))
            {
                pointer = GoValue.PointerTo(GoValue.FromOpaque(LocationType, location));
                s_locationPointers.Add(location, pointer);
            }

            return pointer;
        }
    }

    private static GoLocation? LocationOrNull(GoValue pointer)
    {
        return pointer.IsNil ? null : (GoLocation?)pointer.Elem().Payload;
    }

    private static GoLocation? LocationOf(GoValue receiver)
    {
        return LocationOrNull(receiver);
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

    private static GoValue Marshal(bool ok, byte[]? result, byte[]? error)
    {
        if (!ok)
        {
            throw new GoCallException(error!);
        }

        return Bytes(result!);
    }

    private static void AddTime(string name, GoType[] parameters, GoType[] results, Func<GoTime, GoValue[], GoValue> body)
    {
        TimeType.AddMethod(new GoMethod(name, pointerReceiver: false, new GoFuncSignature(parameters, isVariadic: false, results), (receiver, args) => body(ToTime(receiver), args)));
    }

    private static void AddDuration(string name, GoType[] parameters, GoType[] results, Func<long, GoValue[], GoValue> body)
    {
        DurationType.AddMethod(new GoMethod(name, pointerReceiver: false, new GoFuncSignature(parameters, isVariadic: false, results), (receiver, args) => body(receiver.Int, args)));
    }
}
