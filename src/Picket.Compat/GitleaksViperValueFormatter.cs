using Picket.Engine;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Formats decoded TOML values the way Go's <c>fmt</c> and <c>reflect</c> print them in mapstructure errors.
/// </summary>
internal static class GitleaksViperValueFormatter
{
    /// <summary>Returns the Go type name <c>reflect.Type.String</c> gives a value's dynamic type.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The type name, such as <c>[]interface {}</c> or <c>toml.LocalDate</c>.</returns>
    internal static string TypeName(object value)
    {
        return value switch
        {
            string => "string",
            long => "int64",
            double => "float64",
            bool => "bool",
            GoTomlTable => "map[string]interface {}",
            GoTomlArray => "[]interface {}",
            List<string> => "[]string",
            GoTomlLocalDate => "toml.LocalDate",
            GoTomlLocalTime => "toml.LocalTime",
            GoTomlLocalDateTime => "toml.LocalDateTime",
            GoTomlDateTime => "time.Time",
            _ => throw new ArgumentOutOfRangeException(nameof(value), value.GetType().Name, "Not a decoded TOML value."),
        };
    }

    /// <summary>Returns the Go <c>reflect.Kind</c> name of a value's dynamic type.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The kind name, such as <c>slice</c> or <c>int64</c>.</returns>
    internal static string KindName(object value)
    {
        return value switch
        {
            string => "string",
            long => "int64",
            double => "float64",
            bool => "bool",
            GoTomlTable => "map",
            GoTomlArray or List<string> => "slice",
            GoTomlLocalDate or GoTomlLocalTime or GoTomlLocalDateTime or GoTomlDateTime => "struct",
            _ => throw new ArgumentOutOfRangeException(nameof(value), value.GetType().Name, "Not a decoded TOML value."),
        };
    }

    /// <summary>Formats a value as Go's <c>%v</c> verb does.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The formatted text; map keys are sorted by their UTF-8 bytes, as <c>fmt</c> sorts them.</returns>
    internal static string Format(object value)
    {
        var builder = new StringBuilder();
        Append(builder, value);
        return builder.ToString();
    }

    private static void Append(StringBuilder builder, object value)
    {
        GitleaksConfigStackGuard.Enter();
        switch (value)
        {
            case string text:
                builder.Append(text);
                break;
            case long number:
                builder.Append(GoStrconv.FormatInt(number));
                break;
            case double number:
                builder.Append(GoStrconv.FormatFloat(number, 'g', -1, 64));
                break;
            case bool flag:
                builder.Append(flag ? "true" : "false");
                break;
            case GoTomlTable table:
                {
                    string[] keys = [.. table.OrderedKeys];
                    Array.Sort(keys, GitleaksViperText.Utf8Comparer);
                    builder.Append("map[");
                    for (int index = 0; index < keys.Length; index++)
                    {
                        if (index > 0)
                        {
                            builder.Append(' ');
                        }

                        builder.Append(keys[index]).Append(':');
                        Append(builder, table[keys[index]]);
                    }

                    builder.Append(']');
                    break;
                }

            case GoTomlArray array:
                AppendList(builder, array);
                break;
            case List<string> list:
                AppendList(builder, list);
                break;
            default:
                builder.Append(value.ToString());
                break;
        }
    }

    private static void AppendList(StringBuilder builder, IReadOnlyList<object> items)
    {
        builder.Append('[');
        for (int index = 0; index < items.Count; index++)
        {
            if (index > 0)
            {
                builder.Append(' ');
            }

            Append(builder, items[index]);
        }

        builder.Append(']');
    }
}
