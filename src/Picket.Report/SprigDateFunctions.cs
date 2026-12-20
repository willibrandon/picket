namespace Picket.Report;

/// <summary>
/// Registers Sprig v3.3.0's date.go functions.
/// </summary>
internal static class SprigDateFunctions
{
    /// <summary>
    /// Adds the date functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType str = GoType.String;
        GoType any = SprigValues.Any;
        GoType time = SprigTimeType.TimeType;
        SprigFunctions.Add(functions, "ago", SprigValues.Sig([any], str), static args => GoValue.FromString(Ago(args[0])));
        SprigFunctions.Add(functions, "date", SprigValues.Sig([str, any], str), static args => GoValue.FromString(DateInZone(args[0].StringBytes, args[1], "Local"u8)));
        GoFuncSignature inZone = SprigValues.Sig([str, any, str], str);
        SprigFunctions.Add(functions, "date_in_zone", inZone, static args => GoValue.FromString(DateInZone(args[0].StringBytes, args[1], args[2].StringBytes)));
        SprigFunctions.Add(functions, "dateInZone", inZone, static args => GoValue.FromString(DateInZone(args[0].StringBytes, args[1], args[2].StringBytes)));
        GoFuncSignature modify = SprigValues.Sig([str, time], time);
        SprigFunctions.Add(functions, "date_modify", modify, static args => SprigTimeType.FromTime(SprigDate.DateModify(args[0].StringBytes, SprigTimeType.ToTime(args[1]))));
        SprigFunctions.Add(functions, "dateModify", modify, static args => SprigTimeType.FromTime(SprigDate.DateModify(args[0].StringBytes, SprigTimeType.ToTime(args[1]))));
        GoFuncSignature mustModify = SprigValues.Sig([str, time], time, GoType.Error);
        SprigFunctions.Add(functions, "must_date_modify", mustModify, static args => MustDateModify(args[0].StringBytes, args[1]));
        SprigFunctions.Add(functions, "mustDateModify", mustModify, static args => MustDateModify(args[0].StringBytes, args[1]));
        SprigFunctions.Add(functions, "duration", SprigValues.Sig([any], str), static args => GoValue.FromString(Duration(args[0])));
        SprigFunctions.Add(functions, "durationRound", SprigValues.Sig([any], str), static args => GoValue.FromString(DurationRound(args[0])));
        SprigFunctions.Add(functions, "htmlDate", SprigValues.Sig([any], str), static args => GoValue.FromString(DateInZone("2006-01-02"u8, args[0], "Local"u8)));
        SprigFunctions.Add(functions, "htmlDateInZone", SprigValues.Sig([any, str], str), static args => GoValue.FromString(DateInZone("2006-01-02"u8, args[0], args[1].StringBytes)));
        SprigFunctions.Add(functions, "mustToDate", SprigValues.Sig([str, str], time, GoType.Error), static args => MustToDate(args[0].StringBytes, args[1].StringBytes));
        SprigFunctions.Add(functions, "now", SprigValues.Sig([], time), static _ => SprigTimeType.FromTime(GoTime.Now()));
        SprigFunctions.Add(functions, "toDate", SprigValues.Sig([str, str], time), static args => SprigTimeType.FromTime(SprigDate.ToDate(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "unixEpoch", SprigValues.Sig([time], str), static args => GoValue.FromString(SprigDate.UnixEpoch(SprigTimeType.ToTime(args[0]))));
    }

    private static byte[] DateInZone(ReadOnlySpan<byte> layout, GoValue date, ReadOnlySpan<byte> zone)
    {
        GoType? type = date.Type;
        if (ReferenceEquals(type, SprigTimeType.TimeType))
        {
            return SprigDate.DateInZone(layout, SprigTimeType.ToTime(date), zone);
        }

        if (ReferenceEquals(type, SprigTimeType.TimeType.PointerTo()))
        {
            if (date.IsNil)
            {
                throw new GoCallException(GoMethodCaller.NilDereference);
            }

            return SprigDate.DateInZone(layout, SprigTimeType.ToTime(date.Elem()), zone);
        }

        if (ReferenceEquals(type, GoType.Int64) || ReferenceEquals(type, GoType.Int) || ReferenceEquals(type, GoType.Int32))
        {
            return SprigDate.DateInZone(layout, date.Int, zone);
        }

        return SprigDate.DateInZone(layout, GoTime.Now(), zone);
    }

    private static byte[] Ago(GoValue date)
    {
        GoType? type = date.Type;
        if (ReferenceEquals(type, SprigTimeType.TimeType))
        {
            return SprigDate.Ago(SprigTimeType.ToTime(date));
        }

        if (ReferenceEquals(type, GoType.Int64) || ReferenceEquals(type, GoType.Int))
        {
            return SprigDate.Ago(date.Int);
        }

        return SprigDate.Ago(GoTime.Now());
    }

    private static byte[] Duration(GoValue seconds)
    {
        if (ReferenceEquals(seconds.Type, GoType.String))
        {
            return SprigDate.Duration(seconds.StringBytes);
        }

        return SprigDate.Duration(ReferenceEquals(seconds.Type, GoType.Int64) ? seconds.Int : 0);
    }

    private static byte[] DurationRound(GoValue duration)
    {
        GoType? type = duration.Type;
        if (ReferenceEquals(type, GoType.String))
        {
            return SprigDate.DurationRound(duration.StringBytes);
        }

        if (ReferenceEquals(type, GoType.Int64))
        {
            return SprigDate.DurationRound(duration.Int);
        }

        if (ReferenceEquals(type, SprigTimeType.TimeType))
        {
            return SprigDate.DurationRound(SprigTimeType.ToTime(duration));
        }

        return SprigDate.DurationRound(0);
    }

    private static GoValue MustDateModify(byte[] duration, GoValue time)
    {
        if (!SprigDate.TryMustDateModify(duration, SprigTimeType.ToTime(time), out GoTime result, out byte[]? error))
        {
            throw new GoCallException(error!);
        }

        return SprigTimeType.FromTime(result);
    }

    private static GoValue MustToDate(byte[] layout, byte[] value)
    {
        if (!SprigDate.TryMustToDate(layout, value, out GoTime result, out byte[]? error))
        {
            throw new GoCallException(error!);
        }

        return SprigTimeType.FromTime(result);
    }
}
