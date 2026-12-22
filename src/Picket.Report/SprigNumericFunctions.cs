using Picket.Engine;
using System.Globalization;

namespace Picket.Report;

/// <summary>
/// Ports Sprig v3.3.0's numeric functions.
/// </summary>
internal static class SprigNumericFunctions
{
    private const long MaxListLength = int.MaxValue;

    /// <summary>
    /// Adds the numeric functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType any = SprigValues.Any;
        GoType anys = SprigValues.Anys;
        GoType i64 = GoType.Int64;
        GoType f64 = GoType.Float64;
        GoType integer = GoType.Int;
        SprigFunctions.Add(functions, "atoi", SprigValues.Sig([GoType.String], integer), static args => GoValue.FromInt(Atoi(args[0].StringBytes)));
        SprigFunctions.Add(functions, "int64", SprigValues.Sig([any], i64), static args => SprigValues.Int64(SprigValues.ToInt64(args[0])));
        SprigFunctions.Add(functions, "int", SprigValues.Sig([any], integer), static args => GoValue.FromInt(SprigValues.ToInt(args[0])));
        SprigFunctions.Add(functions, "float64", SprigValues.Sig([any], f64), static args => GoValue.FromFloat64(SprigValues.ToFloat64(args[0])));
        SprigFunctions.Add(functions, "seq", SprigValues.Variadic([SprigValues.Ints], GoType.String), static args => GoValue.FromString(Seq(args)));
        SprigFunctions.Add(functions, "toDecimal", SprigValues.Sig([any], i64), static args => SprigValues.Int64(GoStrconv.TryParseInt(GoFmt.Sprint(args[0]), 8, 64, out long value, out _) ? value : 0));
        SprigFunctions.Add(functions, "until", SprigValues.Sig([integer], SprigValues.Ints), static args => IntList(UntilStep(0, args[0].Int, args[0].Int < 0 ? -1 : 1)));
        SprigFunctions.Add(functions, "untilStep", SprigValues.Sig([integer, integer, integer], SprigValues.Ints), static args => IntList(UntilStep(args[0].Int, args[1].Int, args[2].Int)));
        SprigFunctions.Add(functions, "add1", SprigValues.Sig([any], i64), static args => SprigValues.Int64(unchecked(SprigValues.ToInt64(args[0]) + 1)));
        SprigFunctions.Add(functions, "add", SprigValues.Variadic([anys], i64), static args => SprigValues.Int64(Add(args)));
        SprigFunctions.Add(functions, "sub", SprigValues.Sig([any, any], i64), static args => SprigValues.Int64(unchecked(SprigValues.ToInt64(args[0]) - SprigValues.ToInt64(args[1]))));
        SprigFunctions.Add(functions, "div", SprigValues.Sig([any, any], i64), static args => SprigValues.Int64(Divide(SprigValues.ToInt64(args[0]), SprigValues.ToInt64(args[1]), remainder: false)));
        SprigFunctions.Add(functions, "mod", SprigValues.Sig([any, any], i64), static args => SprigValues.Int64(Divide(SprigValues.ToInt64(args[0]), SprigValues.ToInt64(args[1]), remainder: true)));
        SprigFunctions.Add(functions, "mul", SprigValues.Variadic([any, anys], i64), static args => SprigValues.Int64(Multiply(args)));
        SprigFunctions.Add(functions, "randInt", SprigValues.Sig([integer, integer], integer), static args => GoValue.FromInt(RandInt(args[0].Int, args[1].Int)));
        SprigFunctions.Add(functions, "add1f", SprigValues.Sig([any], f64), static args => DecimalOp(args[0], [GoValue.FromInt(1)], static (a, b) => a.Add(b)));
        SprigFunctions.Add(functions, "addf", SprigValues.Variadic([anys], f64), static args => DecimalOp(GoValue.FromFloat64(0), args, static (a, b) => a.Add(b)));
        SprigFunctions.Add(functions, "subf", SprigValues.Variadic([any, anys], f64), static args => DecimalOp(args[0], args[1..], static (a, b) => a.Sub(b)));
        SprigFunctions.Add(functions, "divf", SprigValues.Variadic([any, anys], f64), static args => DecimalOp(args[0], args[1..], static (a, b) => a.Div(b)));
        SprigFunctions.Add(functions, "mulf", SprigValues.Variadic([any, anys], f64), static args => DecimalOp(args[0], args[1..], static (a, b) => a.Mul(b)));
        GoFuncSignature extreme = SprigValues.Variadic([any, anys], i64);
        SprigFunctions.Add(functions, "biggest", extreme, static args => SprigValues.Int64(Extreme(args, max: true)));
        SprigFunctions.Add(functions, "max", extreme, static args => SprigValues.Int64(Extreme(args, max: true)));
        SprigFunctions.Add(functions, "min", extreme, static args => SprigValues.Int64(Extreme(args, max: false)));
        GoFuncSignature extremeF = SprigValues.Variadic([any, anys], f64);
        SprigFunctions.Add(functions, "maxf", extremeF, static args => GoValue.FromFloat64(ExtremeF(args, max: true)));
        SprigFunctions.Add(functions, "minf", extremeF, static args => GoValue.FromFloat64(ExtremeF(args, max: false)));
        SprigFunctions.Add(functions, "ceil", SprigValues.Sig([any], f64), static args => GoValue.FromFloat64(Math.Ceiling(SprigValues.ToFloat64(args[0]))));
        SprigFunctions.Add(functions, "floor", SprigValues.Sig([any], f64), static args => GoValue.FromFloat64(Math.Floor(SprigValues.ToFloat64(args[0]))));
        SprigFunctions.Add(functions, "round", SprigValues.Variadic([any, integer, SprigValues.Float64s], f64), static args => GoValue.FromFloat64(Round(args)));
    }

    private static long Atoi(byte[] text)
    {
        // strconv.Atoi returns 0 with a syntax error, and the clamped value
        // with a range error; Sprig discards the error.
        _ = GoStrconv.TryParseInt(text, 10, 0, out long value, out _);
        return value;
    }

    private static long Add(GoValue[] args)
    {
        long sum = 0;
        foreach (GoValue value in args)
        {
            sum = unchecked(sum + SprigValues.ToInt64(value));
        }

        return sum;
    }

    private static long Multiply(GoValue[] args)
    {
        long product = SprigValues.ToInt64(args[0]);
        for (int i = 1; i < args.Length; i++)
        {
            product = unchecked(product * SprigValues.ToInt64(args[i]));
        }

        return product;
    }

    private static long Divide(long a, long b, bool remainder)
    {
        if (b == 0)
        {
            throw new GoCallException("runtime error: integer divide by zero");
        }

        if (b == -1)
        {
            return remainder ? 0 : unchecked(-a);
        }

        return remainder ? a % b : a / b;
    }

    private static long RandInt(long min, long max)
    {
        long range = unchecked(max - min);
        if (range <= 0)
        {
            throw new GoCallException("invalid argument to Intn");
        }

        return unchecked(Random.Shared.NextInt64(range) + min);
    }

    private static long Extreme(GoValue[] args, bool max)
    {
        long result = SprigValues.ToInt64(args[0]);
        for (int i = 1; i < args.Length; i++)
        {
            long value = SprigValues.ToInt64(args[i]);
            if (max ? value > result : value < result)
            {
                result = value;
            }
        }

        return result;
    }

    private static double ExtremeF(GoValue[] args, bool max)
    {
        double result = SprigValues.ToFloat64(args[0]);
        for (int i = 1; i < args.Length; i++)
        {
            double value = SprigValues.ToFloat64(args[i]);
            result = max ? Math.Max(result, value) : Math.Min(result, value);
        }

        return result;
    }

    private static double Round(GoValue[] args)
    {
        double roundOn = args.Length > 2 ? args[2].Float : .5;
        double value = SprigValues.ToFloat64(args[0]);
        double places = args[1].Int;
        double pow = GoMath.Pow(10, places);
        double digit = pow * value;
        (_, double fraction) = GoMath.Modf(digit);
        double rounded = fraction >= roundOn ? Math.Ceiling(digit) : Math.Floor(digit);
        return rounded / pow;
    }

    private static GoValue DecimalOp(GoValue first, GoValue[] rest, Func<GoShopspringDecimal, GoShopspringDecimal, GoShopspringDecimal> operation)
    {
        try
        {
            GoShopspringDecimal result = GoShopspringDecimal.FromFloat(SprigValues.ToFloat64(first));
            foreach (GoValue value in rest)
            {
                result = operation(result, GoShopspringDecimal.FromFloat(SprigValues.ToFloat64(value)));
            }

            return GoValue.FromFloat64(result.ToFloat64(out _));
        }
        catch (GoShopspringDecimalPanicException exception)
        {
            throw new GoCallException(exception.Message);
        }
    }

    private static List<long> UntilStep(long start, long stop, long step)
    {
        var values = new List<long>();
        if (stop < start)
        {
            if (step >= 0)
            {
                return values;
            }

            for (long i = start; i > stop; i = unchecked(i + step))
            {
                Append(values, i);
            }

            return values;
        }

        if (step <= 0)
        {
            return values;
        }

        for (long i = start; i < stop; i = unchecked(i + step))
        {
            Append(values, i);
        }

        return values;
    }

    private static void Append(List<long> values, long value)
    {
        if (values.Count >= MaxListLength)
        {
            throw new GoFatalException("runtime: out of memory");
        }

        values.Add(value);
    }

    private static GoValue IntList(List<long> values)
    {
        var elements = new GoValue[values.Count];
        for (int i = 0; i < elements.Length; i++)
        {
            elements[i] = GoValue.FromInt(values[i]);
        }

        return GoValue.FromSlice(SprigValues.Ints, GoSlice.Create(elements));
    }

    private static byte[] Seq(GoValue[] args)
    {
        List<long> values;
        switch (args.Length)
        {
            case 1:
                {
                    long start = 1;
                    long end = args[0].Int;
                    long increment = end < start ? -1 : 1;
                    values = UntilStep(start, unchecked(end + increment), increment);
                    break;
                }

            case 2:
                {
                    long start = args[0].Int;
                    long end = args[1].Int;
                    long step = end < start ? -1 : 1;
                    values = UntilStep(start, unchecked(end + step), step);
                    break;
                }

            case 3:
                {
                    long start = args[0].Int;
                    long end = args[2].Int;
                    long step = args[1].Int;
                    long increment = 1;
                    if (end < start)
                    {
                        increment = -1;
                        if (step > 0)
                        {
                            return [];
                        }
                    }

                    values = UntilStep(start, unchecked(end + increment), step);
                    break;
                }

            default:
                return [];
        }

        var builder = new GoByteBuilder(values.Count * 4);
        for (int i = 0; i < values.Count; i++)
        {
            if (i > 0)
            {
                builder.Append((byte)' ');
            }

            builder.AppendAscii(values[i].ToString(CultureInfo.InvariantCulture));
        }

        return builder.ToArray();
    }
}
