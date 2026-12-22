using Picket.Compat;
using Picket.Engine;
using System.Globalization;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Prints decoded TOML values and <see cref="GitleaksViperConfig" /> in the text format of the Go harness that captured
/// the expectations in <see cref="GoTomlParserTests" /> and <see cref="GitleaksViperConfigReaderTests" />.
/// </summary>
/// <remarks>
/// Values print with a type prefix: <c>s"..."</c> (Go <c>strconv.Quote</c>), <c>i</c>, <c>f</c> (Go <c>%g</c> shortest),
/// <c>b</c>, <c>{...}</c> with keys sorted by UTF-8 bytes, <c>[...]</c>, <c>D</c>/<c>T</c>/<c>DT</c> with the
/// go-toml local date and time fields, and <c>Z"..."</c> with Go's <c>time.Time.String</c>. A config prints one
/// <c>Field=value</c> line per field of Gitleaks' <c>ViperConfig</c>.
/// </remarks>
internal static class GoTomlTestDump
{
    /// <summary>Prints a decoded TOML value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The printed value.</returns>
    internal static string Value(object? value)
    {
        var builder = new StringBuilder();
        AppendValue(builder, value);
        return builder.ToString();
    }

    /// <summary>Prints every field of a config, one line each, ending each line with a newline.</summary>
    /// <param name="config">The config.</param>
    /// <returns>The printed config.</returns>
    internal static string Config(GitleaksViperConfig config)
    {
        var builder = new StringBuilder();
        AppendConfig(builder, config);
        return builder.ToString();
    }

    /// <summary>
    /// Prints the fields of a config that do not hold their Go zero value (<c>""</c>, <c>nil</c>, <c>0</c>,
    /// <c>false</c>), one per line, joined with newlines.
    /// </summary>
    /// <param name="config">The config.</param>
    /// <returns>The printed fields.</returns>
    internal static string CompactConfig(GitleaksViperConfig config)
    {
        return Compact(Config(config));
    }

    /// <summary>Drops the zero-valued lines from a full config dump.</summary>
    /// <param name="dump">A dump from <see cref="Config" /> or the Go harness.</param>
    /// <returns>The remaining lines joined with newlines.</returns>
    internal static string Compact(string dump)
    {
        var lines = new List<string>();
        foreach (string line in dump.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.EndsWith("=\"\"", StringComparison.Ordinal)
                || line.EndsWith("=nil", StringComparison.Ordinal)
                || line.EndsWith("=false", StringComparison.Ordinal)
                || line.EndsWith("=0", StringComparison.Ordinal))
            {
                continue;
            }

            lines.Add(line);
        }

        return string.Join('\n', lines);
    }

    private static string Quote(string value)
    {
        return Encoding.UTF8.GetString(GoStrconv.Quote(Encoding.UTF8.GetBytes(value)));
    }

    private static void AppendValue(StringBuilder builder, object? value)
    {
        switch (value)
        {
            case null:
                builder.Append("nil");
                break;
            case string text:
                builder.Append('s').Append(Quote(text));
                break;
            case long number:
                builder.Append('i').Append(number.ToString(CultureInfo.InvariantCulture));
                break;
            case double number:
                builder.Append('f').Append(GoStrconv.FormatFloat(number, 'g', -1, 64));
                break;
            case bool flag:
                builder.Append('b').Append(flag ? "true" : "false");
                break;
            case GoTomlTable table:
                {
                    string[] keys = [.. table.OrderedKeys];
                    Array.Sort(keys, GitleaksViperText.Utf8Comparer);
                    builder.Append('{');
                    for (int index = 0; index < keys.Length; index++)
                    {
                        if (index > 0)
                        {
                            builder.Append(',');
                        }

                        builder.Append(Quote(keys[index])).Append('=');
                        AppendValue(builder, table[keys[index]]);
                    }

                    builder.Append('}');
                    break;
                }

            case GoTomlArray array:
                builder.Append('[');
                for (int index = 0; index < array.Count; index++)
                {
                    if (index > 0)
                    {
                        builder.Append(',');
                    }

                    AppendValue(builder, array[index]);
                }

                builder.Append(']');
                break;
            case GoTomlLocalDate date:
                builder.Append(CultureInfo.InvariantCulture, $"D{date.Year}-{date.Month}-{date.Day}");
                break;
            case GoTomlLocalTime time:
                AppendTime(builder.Append('T'), time);
                break;
            case GoTomlLocalDateTime dateTime:
                builder.Append(CultureInfo.InvariantCulture, $"DT{dateTime.Date.Year}-{dateTime.Date.Month}-{dateTime.Date.Day}/");
                AppendTime(builder, dateTime.Time);
                break;
            case GoTomlDateTime offset:
                builder.Append('Z').Append(Quote(offset.ToString()));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(value), value.GetType().Name, "Not a decoded TOML value.");
        }
    }

    private static void AppendTime(StringBuilder builder, GoTomlLocalTime time)
    {
        builder.Append(CultureInfo.InvariantCulture, $"{time.Hour}:{time.Minute}:{time.Second}.{time.Nanosecond}/{time.Precision}");
    }

    private static string Strings(IReadOnlyList<string>? values)
    {
        if (values is null)
        {
            return "nil";
        }

        var builder = new StringBuilder("[");
        for (int index = 0; index < values.Count; index++)
        {
            if (index > 0)
            {
                builder.Append(',');
            }

            builder.Append(Quote(values[index]));
        }

        return builder.Append(']').ToString();
    }

    private static string Integer(long? value)
    {
        return value is null ? "nil" : value.Value.ToString(CultureInfo.InvariantCulture);
    }

    private static string Bool(bool value)
    {
        return value ? "true" : "false";
    }

    private static string Allowlist(GitleaksViperRuleAllowlist allowlist)
    {
        return string.Concat(
            "{Description=",
            Quote(allowlist.Description),
            ",Condition=",
            Quote(allowlist.Condition),
            ",Commits=",
            Strings(allowlist.Commits),
            ",Paths=",
            Strings(allowlist.Paths),
            ",RegexTarget=",
            Quote(allowlist.RegexTarget),
            ",Regexes=",
            Strings(allowlist.Regexes),
            ",StopWords=",
            Strings(allowlist.StopWords),
            "}");
    }

    private static void Line(StringBuilder builder, string name, string value)
    {
        builder.Append(name).Append('=').Append(value).Append('\n');
    }

    private static void AppendConfig(StringBuilder builder, GitleaksViperConfig config)
    {
        Line(builder, "Title", Quote(config.Title));
        Line(builder, "Description", Quote(config.Description));
        Line(builder, "Extend.Path", Quote(config.Extend.Path));
        Line(builder, "Extend.URL", Quote(config.Extend.URL));
        Line(builder, "Extend.UseDefault", Bool(config.Extend.UseDefault));
        Line(builder, "Extend.DisabledRules", Strings(config.Extend.DisabledRules));
        if (config.Rules is null)
        {
            Line(builder, "Rules", "nil");
        }
        else
        {
            Line(builder, "Rules", config.Rules.Count.ToString(CultureInfo.InvariantCulture));
            for (int index = 0; index < config.Rules.Count; index++)
            {
                AppendRule(builder, string.Create(CultureInfo.InvariantCulture, $"Rules[{index}]."), config.Rules[index]);
            }
        }

        Line(builder, "AllowList", config.AllowList is null ? "nil" : GlobalAllowlist(config.AllowList));
        if (config.Allowlists is null)
        {
            Line(builder, "Allowlists", "nil");
        }
        else
        {
            Line(builder, "Allowlists", config.Allowlists.Count.ToString(CultureInfo.InvariantCulture));
            for (int index = 0; index < config.Allowlists.Count; index++)
            {
                Line(builder, string.Create(CultureInfo.InvariantCulture, $"Allowlists[{index}]"), GlobalAllowlist(config.Allowlists[index]));
            }
        }

        Line(builder, "MinVersion", Quote(config.MinVersion));
    }

    private static string GlobalAllowlist(GitleaksViperGlobalAllowlist allowlist)
    {
        return string.Concat("TargetRules:", Strings(allowlist.TargetRules), ",", Allowlist(allowlist));
    }

    private static void AppendRule(StringBuilder builder, string prefix, GitleaksViperRule rule)
    {
        Line(builder, prefix + "ID", Quote(rule.ID));
        Line(builder, prefix + "Description", Quote(rule.Description));
        Line(builder, prefix + "Path", Quote(rule.Path));
        Line(builder, prefix + "Regex", Quote(rule.Regex));
        Line(builder, prefix + "SecretGroup", rule.SecretGroup.ToString(CultureInfo.InvariantCulture));
        Line(builder, prefix + "Entropy", GoStrconv.FormatFloat(rule.Entropy, 'g', -1, 64));
        Line(builder, prefix + "Keywords", Strings(rule.Keywords));
        Line(builder, prefix + "Tags", Strings(rule.Tags));
        Line(builder, prefix + "AllowList", rule.AllowList is null ? "nil" : Allowlist(rule.AllowList));
        if (rule.Allowlists is null)
        {
            Line(builder, prefix + "Allowlists", "nil");
        }
        else
        {
            Line(builder, prefix + "Allowlists", rule.Allowlists.Count.ToString(CultureInfo.InvariantCulture));
            for (int index = 0; index < rule.Allowlists.Count; index++)
            {
                Line(builder, string.Create(CultureInfo.InvariantCulture, $"{prefix}Allowlists[{index}]"), Allowlist(rule.Allowlists[index]));
            }
        }

        if (rule.Required is null)
        {
            Line(builder, prefix + "Required", "nil");
        }
        else
        {
            Line(builder, prefix + "Required", rule.Required.Count.ToString(CultureInfo.InvariantCulture));
            for (int index = 0; index < rule.Required.Count; index++)
            {
                GitleaksViperRequired required = rule.Required[index];
                Line(
                    builder,
                    string.Create(CultureInfo.InvariantCulture, $"{prefix}Required[{index}]"),
                    string.Concat("{ID=", Quote(required.ID), ",WithinLines=", Integer(required.WithinLines), ",WithinColumns=", Integer(required.WithinColumns), "}"));
            }
        }

        Line(builder, prefix + "SkipReport", Bool(rule.SkipReport));
    }
}
