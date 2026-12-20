using Picket.Engine;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Decodes viper settings into <see cref="GitleaksViperConfig" /> exactly as <c>viper.Unmarshal</c> does with viper
/// 1.19's default mapstructure 1.5 configuration: weakly typed input and the string-to-duration and comma-split hooks.
/// </summary>
/// <remarks>
/// <para>
/// Fields match keys case-insensitively with <c>strings.EqualFold</c>. Weak decoding turns booleans and numbers into
/// strings (<c>true</c> is <c>"1"</c>), strings into numbers and booleans with <c>strconv</c>, and a single value into a
/// one-element slice; the hook splits a string bound for any slice on commas, and an empty string or empty table
/// becomes an empty slice. A value bound for a struct must be a table; a date or time value decodes to an empty struct.
/// Every failure is collected and reported as mapstructure's <c>N error(s) decoding:</c> list, sorted, with values
/// printed by Go's <c>%v</c>.
/// </para>
/// <para>
/// See <c>github.com/mitchellh/mapstructure@v1.5.0/mapstructure.go</c>, <c>decode_hooks.go</c>, and
/// <c>error.go</c>, and <c>github.com/spf13/viper@v1.19.0/viper.go</c> (<c>defaultDecoderConfig</c>).
/// </para>
/// </remarks>
internal sealed class GitleaksViperDecoder
{
    private const double TwoPow63 = 9223372036854775808.0;

    private readonly List<string> _errors = [];

    /// <summary>Decodes settings as <c>viper.Unmarshal(&amp;vc)</c> does for Gitleaks' <c>ViperConfig</c>.</summary>
    /// <param name="settings">The tree <see cref="GitleaksViperSettings.AllSettings" /> returned.</param>
    /// <param name="config">The decoded config when decoding succeeds.</param>
    /// <param name="error">mapstructure's error text when it does not.</param>
    /// <returns><see langword="true" /> when every value decodes.</returns>
    internal static bool TryDecode(GoTomlTable settings, [NotNullWhen(true)] out GitleaksViperConfig? config, [NotNullWhen(false)] out string? error)
    {
        var decoder = new GitleaksViperDecoder();
        GitleaksViperConfig result = decoder.DecodeConfig(settings);
        if (decoder._errors.Count == 0)
        {
            config = result;
            error = null;
            return true;
        }

        string[] points = new string[decoder._errors.Count];
        for (int index = 0; index < points.Length; index++)
        {
            points[index] = string.Concat("* ", decoder._errors[index]);
        }

        Array.Sort(points, GitleaksViperText.Utf8Comparer);
        config = null;
        error = string.Concat(
            points.Length.ToString(CultureInfo.InvariantCulture),
            " error(s) decoding:\n\n",
            string.Join('\n', points));
        return false;
    }

    /// <summary>Converts a float to an integer as Go's <c>int64(f)</c> does on amd64, where out-of-range values give the minimum.</summary>
    /// <param name="value">The float.</param>
    /// <returns>The truncated integer.</returns>
    internal static long ConvertFloatToInt64(double value)
    {
        if (double.IsNaN(value) || value >= TwoPow63 || value < -TwoPow63)
        {
            return long.MinValue;
        }

        return (long)value;
    }

    private static string Join(string name, string field)
    {
        return name.Length == 0 ? field : string.Concat(name, ".", field);
    }

    private static bool TryGetField(GoTomlTable? table, string fieldName, [NotNullWhen(true)] out object? value)
    {
        if (table is null)
        {
            value = null;
            return false;
        }

        if (table.TryGetValue(fieldName, out value))
        {
            return true;
        }

        foreach (KeyValuePair<string, object> entry in table)
        {
            if (GitleaksViperText.EqualFold(entry.Key, fieldName))
            {
                value = entry.Value;
                return true;
            }
        }

        value = null;
        return false;
    }

    private static bool IsStructValue(object value)
    {
        return value is GoTomlLocalDate or GoTomlLocalTime or GoTomlLocalDateTime or GoTomlDateTime;
    }

    private GitleaksViperConfig DecodeConfig(GoTomlTable settings)
    {
        var config = new GitleaksViperConfig(settings);
        if (TryGetField(settings, "Title", out object? value))
        {
            config.Title = DecodeString("Title", value);
        }

        if (TryGetField(settings, "Description", out value))
        {
            config.Description = DecodeString("Description", value);
        }

        if (TryGetField(settings, "Extend", out value))
        {
            config.Extend = DecodeStruct("Extend", value, DecodeExtend) ?? new GitleaksViperExtend();
        }

        if (TryGetField(settings, "Rules", out value))
        {
            config.Rules = DecodeSlice("Rules", value, (name, element) => DecodeStruct(name, element, DecodeRule));
        }

        if (TryGetField(settings, "AllowList", out value))
        {
            config.AllowList = DecodeStruct("AllowList", value, DecodeGlobalAllowlist);
        }

        if (TryGetField(settings, "Allowlists", out value))
        {
            config.Allowlists = DecodeSlice("Allowlists", value, (name, element) => DecodeStruct(name, element, DecodeGlobalAllowlist));
        }

        if (TryGetField(settings, "MinVersion", out value))
        {
            config.MinVersion = DecodeString("MinVersion", value);
        }

        return config;
    }

    private GitleaksViperExtend DecodeExtend(string name, GoTomlTable? table)
    {
        var extend = new GitleaksViperExtend { Raw = table };
        if (TryGetField(table, "Path", out object? value))
        {
            extend.Path = DecodeString(Join(name, "Path"), value);
        }

        if (TryGetField(table, "URL", out value))
        {
            extend.URL = DecodeString(Join(name, "URL"), value);
        }

        if (TryGetField(table, "UseDefault", out value))
        {
            extend.UseDefault = DecodeBool(Join(name, "UseDefault"), value);
        }

        if (TryGetField(table, "DisabledRules", out value))
        {
            extend.DisabledRules = DecodeStringSlice(Join(name, "DisabledRules"), value);
        }

        return extend;
    }

    private GitleaksViperRule DecodeRule(string name, GoTomlTable? table)
    {
        var rule = new GitleaksViperRule { Raw = table };
        if (TryGetField(table, "ID", out object? value))
        {
            rule.ID = DecodeString(Join(name, "ID"), value);
        }

        if (TryGetField(table, "Description", out value))
        {
            rule.Description = DecodeString(Join(name, "Description"), value);
        }

        if (TryGetField(table, "Path", out value))
        {
            rule.Path = DecodeString(Join(name, "Path"), value);
        }

        if (TryGetField(table, "Regex", out value))
        {
            rule.Regex = DecodeString(Join(name, "Regex"), value);
        }

        if (TryGetField(table, "SecretGroup", out value))
        {
            rule.SecretGroup = DecodeInt(Join(name, "SecretGroup"), value);
        }

        if (TryGetField(table, "Entropy", out value))
        {
            rule.Entropy = DecodeFloat(Join(name, "Entropy"), value);
        }

        if (TryGetField(table, "Keywords", out value))
        {
            rule.Keywords = DecodeStringSlice(Join(name, "Keywords"), value);
        }

        if (TryGetField(table, "Tags", out value))
        {
            rule.Tags = DecodeStringSlice(Join(name, "Tags"), value);
        }

        if (TryGetField(table, "AllowList", out value))
        {
            rule.AllowList = DecodeStruct(Join(name, "AllowList"), value, DecodeRuleAllowlist);
        }

        if (TryGetField(table, "Allowlists", out value))
        {
            rule.Allowlists = DecodeSlice(Join(name, "Allowlists"), value, (elementName, element) => DecodeStruct(elementName, element, DecodeRuleAllowlist));
        }

        if (TryGetField(table, "Required", out value))
        {
            rule.Required = DecodeSlice(Join(name, "Required"), value, (elementName, element) => DecodeStruct(elementName, element, DecodeRequired));
        }

        if (TryGetField(table, "SkipReport", out value))
        {
            rule.SkipReport = DecodeBool(Join(name, "SkipReport"), value);
        }

        return rule;
    }

    private GitleaksViperRuleAllowlist DecodeRuleAllowlist(string name, GoTomlTable? table)
    {
        var allowlist = new GitleaksViperRuleAllowlist();
        DecodeAllowlistFields(name, table, allowlist);
        return allowlist;
    }

    private GitleaksViperGlobalAllowlist DecodeGlobalAllowlist(string name, GoTomlTable? table)
    {
        var allowlist = new GitleaksViperGlobalAllowlist();
        if (TryGetField(table, "TargetRules", out object? value))
        {
            allowlist.TargetRules = DecodeStringSlice(Join(name, "TargetRules"), value);
        }

        DecodeAllowlistFields(name, table, allowlist);
        return allowlist;
    }

    private void DecodeAllowlistFields(string name, GoTomlTable? table, GitleaksViperRuleAllowlist allowlist)
    {
        allowlist.Raw = table;
        if (TryGetField(table, "Description", out object? value))
        {
            allowlist.Description = DecodeString(Join(name, "Description"), value);
        }

        if (TryGetField(table, "Condition", out value))
        {
            allowlist.Condition = DecodeString(Join(name, "Condition"), value);
        }

        if (TryGetField(table, "Commits", out value))
        {
            allowlist.Commits = DecodeStringSlice(Join(name, "Commits"), value);
        }

        if (TryGetField(table, "Paths", out value))
        {
            allowlist.Paths = DecodeStringSlice(Join(name, "Paths"), value);
        }

        if (TryGetField(table, "RegexTarget", out value))
        {
            allowlist.RegexTarget = DecodeString(Join(name, "RegexTarget"), value);
        }

        if (TryGetField(table, "Regexes", out value))
        {
            allowlist.Regexes = DecodeStringSlice(Join(name, "Regexes"), value);
        }

        if (TryGetField(table, "StopWords", out value))
        {
            allowlist.StopWords = DecodeStringSlice(Join(name, "StopWords"), value);
        }
    }

    private GitleaksViperRequired DecodeRequired(string name, GoTomlTable? table)
    {
        var required = new GitleaksViperRequired { Raw = table };
        if (TryGetField(table, "ID", out object? value))
        {
            required.ID = DecodeString(Join(name, "ID"), value);
        }

        if (TryGetField(table, "withinLines", out value))
        {
            required.WithinLines = DecodeIntPointer(Join(name, "withinLines"), value);
        }

        if (TryGetField(table, "withinColumns", out value))
        {
            required.WithinColumns = DecodeIntPointer(Join(name, "withinColumns"), value);
        }

        return required;
    }

    private T? DecodeStruct<T>(string name, object data, Func<string, GoTomlTable?, T> decodeFields)
        where T : class
    {
        if (data is GoTomlTable table)
        {
            return decodeFields(name, table);
        }

        if (IsStructValue(data))
        {
            return decodeFields(name, null);
        }

        _errors.Add(string.Concat("'", name, "' expected a map, got '", GitleaksViperValueFormatter.KindName(data), "'"));
        return null;
    }

    private static List<T> DecodeSlice<T>(string name, object data, Func<string, object, T?> decodeElement)
        where T : class
    {
        IReadOnlyList<object> items = ToSliceItems(data);
        var result = new List<T>(items.Count);
        for (int index = 0; index < items.Count; index++)
        {
            T? element = decodeElement(string.Concat(name, "[", index.ToString(CultureInfo.InvariantCulture), "]"), items[index]);
            if (element is not null)
            {
                result.Add(element);
            }
        }

        return result;
    }

    private List<string> DecodeStringSlice(string name, object data)
    {
        IReadOnlyList<object> items = ToSliceItems(data);
        var result = new List<string>(items.Count);
        for (int index = 0; index < items.Count; index++)
        {
            result.Add(DecodeString(string.Concat(name, "[", index.ToString(CultureInfo.InvariantCulture), "]"), items[index]));
        }

        return result;
    }

    private static IReadOnlyList<object> ToSliceItems(object data)
    {
        if (data is string text)
        {
            data = text.Length == 0 ? new List<string>() : [.. text.Split(',')];
        }

        return data switch
        {
            GoTomlArray array => array,
            List<string> list => list,
            GoTomlTable { Count: 0 } => [],
            _ => [data],
        };
    }

    private string Unconvertible(string name, string targetType, object data)
    {
        _errors.Add(string.Concat(
            "'",
            name,
            "' expected type '",
            targetType,
            "', got unconvertible type '",
            GitleaksViperValueFormatter.TypeName(data),
            "', value: '",
            GitleaksViperValueFormatter.Format(data),
            "'"));
        return string.Empty;
    }

    private string DecodeString(string name, object data)
    {
        return data switch
        {
            string text => text,
            bool flag => flag ? "1" : "0",
            long number => GoStrconv.FormatInt(number),
            double number => GoStrconv.FormatFloat(number, 'f', -1, 64),
            _ => Unconvertible(name, "string", data),
        };
    }

    private long DecodeInt(string name, object data)
    {
        switch (data)
        {
            case long number:
                return number;
            case double number:
                return ConvertFloatToInt64(number);
            case bool flag:
                return flag ? 1 : 0;
            case string text:
                if (!GoStrconv.TryParseInt(Encoding.UTF8.GetBytes(text.Length == 0 ? "0" : text), 0, 64, out long value, out GoNumError? error))
                {
                    _errors.Add(string.Concat("cannot parse '", name, "' as int: ", error!.Message));
                    return 0;
                }

                return value;
            default:
                Unconvertible(name, "int", data);
                return 0;
        }
    }

    private long? DecodeIntPointer(string name, object data)
    {
        int errorCount = _errors.Count;
        long value = DecodeInt(name, data);
        return _errors.Count == errorCount ? value : null;
    }

    private double DecodeFloat(string name, object data)
    {
        switch (data)
        {
            case long number:
                return number;
            case double number:
                return number;
            case bool flag:
                return flag ? 1 : 0;
            case string text:
                if (!GoStrconv.TryParseFloat(Encoding.UTF8.GetBytes(text.Length == 0 ? "0" : text), 64, out double value, out GoNumError? error))
                {
                    _errors.Add(string.Concat("cannot parse '", name, "' as float: ", error!.Message));
                    return 0;
                }

                return value;
            default:
                Unconvertible(name, "float64", data);
                return 0;
        }
    }

    private bool DecodeBool(string name, object data)
    {
        switch (data)
        {
            case bool flag:
                return flag;
            case long number:
                return number != 0;
            case double number:
                return number != 0;
            case string text:
                if (GoStrconv.TryParseBool(Encoding.UTF8.GetBytes(text), out bool value, out GoNumError? error))
                {
                    return value;
                }

                if (text.Length != 0)
                {
                    _errors.Add(string.Concat("cannot parse '", name, "' as bool: ", error!.Message));
                }

                return false;
            default:
                Unconvertible(name, "bool", data);
                return false;
        }
    }
}
