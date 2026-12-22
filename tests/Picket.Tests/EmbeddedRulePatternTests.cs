using Picket.Compat;
using Picket.Engine;
using Picket.Rules;
using Scout.Text.Regex;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests the built-in rule patterns that are written out so Go's regexp parser accepts them.
/// </summary>
[TestClass]
public sealed class EmbeddedRulePatternTests
{
    // The patterns as written before they were rewritten for Go, which rejects each with "invalid repeat count".
    private const string OriginalConnectionStringPassword =
        """(?i)\b(?:server|data[ \t]+source|datasource|host|hostname|address|addr|network[ \t]+address|user[ \t]*id|userid|uid|user|username|database|databasename|initial[ \t]+catalog|port|provider|dsn|driver)[ \t]*=[^;\r\n]{0,256};(?:[ \t]*[a-z][a-z0-9 _.-]{0,40}=[^;\r\n]{0,256};){0,16}[ \t]*(?:password|pwd)[ \t]*=[ \t]*(\{(?:[^}\r\n]|\}\}){1,256}\}|(?:[^\\;\r\n"'\x60]|\\[^nr;\r\n"'\x60]){5,256})""";

    private const string OriginalAzureSasSignature =
        """(?i)(?:[?&](?:sv|se|sp|sr)=[^&\s'"\x60]{1,256}){2,8}&sig=([A-Za-z0-9%+/]{20,}(?:%3D|=){0,2})""";

    private const string OriginalGitHubAppToken =
        """\b(ghu_[0-9A-Za-z]{36}|ghs_(?:[0-9A-Za-z]{36}|[0-9]{1,20}_[A-Za-z0-9_-]{8,256}\.[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{8,1024}))(?:[\x60'"\s;,&?#]|\\[nr]|$)""";

    /// <summary>
    /// Verifies a counted repeat is written as its required copies followed by nested optional copies.
    /// </summary>
    /// <param name="min">The minimum number of copies.</param>
    /// <param name="max">The maximum number of copies.</param>
    /// <param name="expected">The written-out repeat.</param>
    [TestMethod]
    [DataRow(0, 0, "")]
    [DataRow(0, 1, "(?:a[bc])?")]
    [DataRow(1, 1, "a[bc]")]
    [DataRow(2, 2, "a[bc]a[bc]")]
    [DataRow(0, 3, "(?:a[bc](?:a[bc](?:a[bc])?)?)?")]
    [DataRow(2, 4, "a[bc]a[bc](?:a[bc](?:a[bc])?)?")]
    public void RepeatWritesNestedOptionalCopies(int min, int max, string expected)
    {
        Assert.AreEqual(expected, EmbeddedRulePattern.Repeat("a[bc]", min, max));
    }

    /// <summary>
    /// Verifies the written-out repeat finds the same matches and groups as the counted repeat it replaces,
    /// including where the greedy preference decides between a longer repeat and a later group.
    /// </summary>
    /// <param name="min">The minimum number of copies.</param>
    /// <param name="max">The maximum number of copies.</param>
    [TestMethod]
    [DataRow(0, 1)]
    [DataRow(0, 4)]
    [DataRow(1, 3)]
    [DataRow(2, 5)]
    [DataRow(3, 3)]
    public void RepeatMatchesCountedRepeat(int min, int max)
    {
        const string Expression = "[ab][a-c]{0,2};";
        string suffix = "([a-c;]{0,3})d";
        GoRegexp counted = Compile("(?:" + Expression + "){" + min + "," + max + "}" + suffix);
        GoRegexp written = Compile(EmbeddedRulePattern.Repeat(Expression, min, max) + suffix);
        var random = new Random(min * 31 + max);

        for (int sample = 0; sample < 4000; sample++)
        {
            byte[] input = Encoding.ASCII.GetBytes(RandomText(random, "abc;d ", random.Next(0, 24)));
            Assert.AreEqual(
                Format(counted.FindAllStringSubmatchIndex(input, -1)),
                Format(written.FindAllStringSubmatchIndex(input, -1)),
                Encoding.ASCII.GetString(input));
        }
    }

    /// <summary>
    /// Verifies each built-in pattern rewritten for Go finds exactly the matches and secrets the original pattern
    /// found, on inputs at each repeat bound and on random inputs built from the pieces each pattern matches, and
    /// that Go rejected the original and accepts the rewrite.
    /// </summary>
    /// <param name="rulePack">The built-in rule pack holding the rule.</param>
    /// <param name="ruleId">The rule identifier.</param>
    [TestMethod]
    [DataRow(PicketRulePackNames.Strict, "picket-strict-connection-string-password")]
    [DataRow(PicketRulePackNames.Strict, "picket-strict-azure-sas-signature")]
    [DataRow(PicketRulePackNames.Default, "picket-github-app-token")]
    public void RewrittenPatternsMatchOriginalText(string rulePack, string ruleId)
    {
        string original = GetOriginalPattern(ruleId);
        string rewritten = PicketConfigLoader.LoadBuiltInRulePack(rulePack).Rules.Single(rule => rule.Id == ruleId).Pattern;
        ByteRegex before = GitleaksRegexCompiler.Compile(original);
        ByteRegex after = GitleaksRegexCompiler.Compile(rewritten);
        List<byte[]> inputs = CreateInputs(ruleId);
        int matched = 0;

        Assert.StartsWith("error parsing regexp: invalid repeat count: ", GoRegexpSyntax.Validate(original)?.Message);
        Assert.IsNull(GoRegexpSyntax.Validate(rewritten));
        foreach (byte[] input in inputs)
        {
            string expected = FindAll(before, input);
            Assert.AreEqual(expected, FindAll(after, input), Convert.ToHexString(input));
            matched += expected.Length == 0 ? 0 : 1;
        }

        Assert.IsGreaterThan(inputs.Count / 20, matched);
    }

    /// <summary>
    /// Verifies the original and rewritten patterns stop at the same repeat bounds: what matches at each bound, and
    /// what no longer matches, or matches from a later start, one past it.
    /// </summary>
    /// <param name="rulePack">The built-in rule pack holding the rule.</param>
    /// <param name="ruleId">The rule identifier.</param>
    /// <param name="input">The input.</param>
    /// <param name="expectedMatch">The match, or <see langword="null" /> when nothing matches.</param>
    /// <param name="expectedSecret">The secret group.</param>
    [TestMethod]
    [DynamicData(nameof(RepeatBoundCases))]
    public void RewrittenPatternsKeepRepeatBounds(string rulePack, string ruleId, string input, string? expectedMatch, string? expectedSecret)
    {
        string original = GetOriginalPattern(ruleId);
        string rewritten = PicketConfigLoader.LoadBuiltInRulePack(rulePack).Rules.Single(rule => rule.Id == ruleId).Pattern;
        byte[] bytes = Encoding.UTF8.GetBytes(input);

        foreach (string pattern in new[] { original, rewritten })
        {
            ByteRegexCaptures? captures = GitleaksRegexCompiler.Compile(pattern).FindCaptures(bytes, 0);
            if (expectedMatch is null)
            {
                Assert.IsNull(captures);
                continue;
            }

            Assert.IsNotNull(captures);
            ByteRegexMatch match = captures.GetGroup(0)!.Value;
            ByteRegexMatch secret = captures.GetGroup(1)!.Value;
            Assert.AreEqual(expectedMatch, Encoding.UTF8.GetString(bytes[match.Start..match.End]));
            Assert.AreEqual(expectedSecret, Encoding.UTF8.GetString(bytes[secret.Start..secret.End]));
        }
    }

    /// <summary>
    /// Gets inputs at and one past each repeat bound of the rewritten patterns.
    /// </summary>
    public static IEnumerable<object?[]> RepeatBoundCases
    {
        get
        {
            const string Strict = PicketRulePackNames.Strict;
            const string Connection = "picket-strict-connection-string-password";
            const string Sas = "picket-strict-azure-sas-signature";
            string password = string.Concat("Kq7#", "xW2p");
            string signature = string.Concat("U2lnbmF0dXJl", "MTIzNDU2Nzg5MA%3D%3D");

            string Pairs(int count, string key = "k", string value = "x") =>
                string.Concat(Enumerable.Range(0, count).Select(index => (index == 0 ? key : "k") + "=" + (index == 0 ? value : "x") + ";"));

            string connection16 = "Server=db;" + Pairs(16) + "Password=" + password;
            yield return [Strict, Connection, connection16, connection16, password];
            yield return [Strict, Connection, "Server=db;" + Pairs(17) + "Password=" + password, null, null];
            string value256 = "Server=db;" + Pairs(16, value: new string('v', 256)) + "Password=" + password;
            yield return [Strict, Connection, value256, value256, password];
            yield return [Strict, Connection, "Server=db;" + Pairs(16, value: new string('v', 257)) + "Password=" + password, null, null];
            string key41 = "Server=db;" + Pairs(16, key: new string('k', 41)) + "Password=" + password;
            yield return [Strict, Connection, key41, key41, password];
            yield return [Strict, Connection, "Server=db;" + Pairs(16, key: new string('k', 42)) + "Password=" + password, null, null];

            string Parameters(int count, int valueLength = 1) =>
                string.Concat(Enumerable.Range(0, count).Select(index =>
                    (index == 0 ? "?" : "&") + (index % 2 == 0 ? "sv=" : "sp=") + (index == 0 ? new string('r', valueLength) : "r")));

            yield return [Strict, Sas, "https://a.example.invalid/c" + Parameters(1) + "&sig=" + signature, null, null];
            string sas2 = Parameters(2) + "&sig=" + signature;
            yield return [Strict, Sas, "https://a.example.invalid/c" + sas2, sas2, signature];
            string sas8 = Parameters(8) + "&sig=" + signature;
            yield return [Strict, Sas, "https://a.example.invalid/c" + sas8, sas8, signature];
            string sas9 = Parameters(9) + "&sig=" + signature;
            yield return [Strict, Sas, "https://a.example.invalid/c" + sas9, sas9[sas9.IndexOf('&', StringComparison.Ordinal)..], signature];
            string sas256 = Parameters(2, 256) + "&sig=" + signature;
            yield return [Strict, Sas, "https://a.example.invalid/c" + sas256, sas256, signature];
            yield return [Strict, Sas, "https://a.example.invalid/c" + Parameters(2, 257) + "&sig=" + signature, null, null];

            foreach ((int first, int second, bool matches) in new[] { (8, 8, true), (1024, 1024, true), (1025, 8, false), (8, 1025, false), (1000, 1001, true) })
            {
                string token = string.Concat("ghs_", "12345_", new string('h', 40), ".", new string('p', first), ".", new string('s', second));
                yield return matches
                    ? [PicketRulePackNames.Default, "picket-github-app-token", "token=" + token + "\"", token + "\"", token]
                    : [PicketRulePackNames.Default, "picket-github-app-token", "token=" + token + "\"", null, null];
            }
        }
    }

    private static string GetOriginalPattern(string ruleId) => ruleId switch
    {
        "picket-strict-connection-string-password" => OriginalConnectionStringPassword,
        "picket-strict-azure-sas-signature" => OriginalAzureSasSignature,
        _ => OriginalGitHubAppToken,
    };

    private static List<byte[]> CreateInputs(string ruleId)
    {
        var inputs = new List<byte[]>();
        var random = new Random(ruleId.Length);
        switch (ruleId)
        {
            case "picket-strict-connection-string-password":
                // Each count of pairs before the password around the limit of 16, with values and keys at their limits.
                foreach (int pairs in new[] { 0, 1, 15, 16, 17, 18 })
                {
                    foreach (int valueLength in new[] { 0, 255, 256, 257 })
                    {
                        foreach (int keyLength in new[] { 1, 41, 42 })
                        {
                            var text = new StringBuilder("Server=db;");
                            for (int pair = 0; pair < pairs; pair++)
                            {
                                text.Append(pair == pairs / 2 ? new string('k', keyLength) : "Key" + pair)
                                    .Append('=')
                                    .Append(pair == pairs - 1 ? new string('v', valueLength) : "x")
                                    .Append(';');
                            }

                            inputs.Add(Encoding.UTF8.GetBytes(text.Append("Password=Kq7#xW2p;").ToString()));
                        }
                    }
                }

                for (int sample = 0; sample < 6000; sample++)
                {
                    List<string> pieces =
                    [
                        Pick(random, "", "", "", " ", "x", "\u212A", "a "),
                        Pick(random, "Server", "server", "Data Source", "data\tsource", "Network Address", "User Id", "uid", "Host", "\u017Ferver", "networ\u212A address", "Database", "Pass"),
                        Pick(random, "=", " =", "\t= ", " "),
                        Noisy(random, "abcd =\"'`{}\\\u00E9", ";\n", Length(random, 256)),
                        ";",
                    ];
                    int pairs = random.Next(4) == 0 ? random.Next(14, 19) : random.Next(0, 4);
                    for (int pair = 0; pair < pairs; pair++)
                    {
                        pieces.Add(Pick(random, "", " ", "\t", "  "));
                        pieces.Add(Pick(random, "k", "k", "k", "K", "9", "\u212A", "\u017F") + Noisy(random, "ab9 _.-", "=;", Length(random, 40)));
                        pieces.Add("=");
                        pieces.Add(Noisy(random, "abcd =\"'`{}\\", ";\r", Length(random, 256)));
                        pieces.Add(";");
                    }

                    pieces.Add(Pick(random, "", " ", "\t"));
                    pieces.Add(Pick(random, "Password", "pwd", "PWD", "pa\u017F\u017Fword", "Passwd"));
                    pieces.Add(Pick(random, "=", " = ", "=\t", "= "));
                    pieces.Add(random.Next(3) == 0
                        ? "{" + Noisy(random, "abc{;}}", "\r\n}", Length(random, 256)) + Pick(random, "}", "}", "}}", "")
                        : Noisy(random, "abcdefgK7#\u00E9", ";\\nr\"'`\r", random.Next(3) == 0 ? Length(random, 256) : random.Next(3, 12)));
                    pieces.Add(Pick(random, "", ";", ";Encrypt=true", "\n", "\"", "\\n"));
                    inputs.Add(Mutate(random, pieces));
                }

                break;

            case "picket-strict-azure-sas-signature":
                // Each count of parameters before the signature around the limits of 2 and 8, with values at their limit.
                foreach (int parameters in new[] { 1, 2, 3, 7, 8, 9, 10 })
                {
                    foreach (int valueLength in new[] { 1, 256, 257 })
                    {
                        var text = new StringBuilder("https://storage.example.invalid/c/b");
                        for (int parameter = 0; parameter < parameters; parameter++)
                        {
                            text.Append(parameter == 0 ? '?' : '&')
                                .Append(parameter % 2 == 0 ? "sv=" : "sp=")
                                .Append(parameter == parameters - 1 ? new string('v', valueLength) : "r");
                        }

                        inputs.Add(Encoding.UTF8.GetBytes(text.Append("&sig=U2lnbmF0dXJlMTIzNDU2Nzg5MA%3D%3D").ToString()));
                    }
                }

                for (int sample = 0; sample < 6000; sample++)
                {
                    List<string> pieces = [Pick(random, "https://a.example.invalid/c", "", "x", "'")];
                    int parameters = random.Next(4) == 0 ? random.Next(6, 11) : random.Next(1, 5);
                    for (int parameter = 0; parameter < parameters; parameter++)
                    {
                        pieces.Add(Pick(random, "?", "&", "&", "&", "&&"));
                        pieces.Add(Pick(random, "sv", "se", "SP", "sr", "sv", "se", "st", "\u017Fv"));
                        pieces.Add(Pick(random, "=", "=", "=", ""));
                        pieces.Add(Noisy(random, "ab09%:-+=\u00E9", " '`\"\n\t&", Math.Max(1, Length(random, 256))));
                    }

                    pieces.Add(Pick(random, "&sig=", "&SIG=", "&sig=", "&sig", "&\u017Fig="));
                    pieces.Add(Noisy(random, "Ab9%+/", "=& ", random.Next(4) == 0 ? random.Next(15, 25) : random.Next(20, 60)));
                    pieces.Add(Pick(random, "", "%3D", "%3D%3D", "==", "=", "===", "%3", "'"));
                    inputs.Add(Mutate(random, pieces));
                }

                break;

            default:
                // Each length of the two dotted segments around the old limit of 1024, which the rewrite splits at 1000.
                foreach (int firstLength in new[] { 7, 8, 999, 1000, 1001, 1023, 1024, 1025 })
                {
                    foreach (int secondLength in new[] { 8, 1000, 1024, 1025 })
                    {
                        foreach (string end in new[] { "", " ", "\"", "x", "\\n", ".", "-" })
                        {
                            string token = string.Concat(
                                "ghs_12345_",
                                RandomText(random, "abcXYZ019_-", 40),
                                ".",
                                RandomText(random, "abcXYZ019_-", firstLength),
                                ".",
                                RandomText(random, "abcXYZ019_-", secondLength));
                            inputs.Add(Encoding.UTF8.GetBytes("token = " + token + end));
                        }
                    }
                }

                for (int sample = 0; sample < 3000; sample++)
                {
                    List<string> pieces = [Pick(random, "", "", " ", "token=\"", "x", "\u00E9")];
                    if (random.Next(4) == 0)
                    {
                        pieces.Add(Pick(random, "ghu_", "ghs_", "GHU_"));
                        pieces.Add(Noisy(random, "aZ09", "_-", random.Next(2) == 0 ? 36 : random.Next(34, 39)));
                    }
                    else
                    {
                        pieces.Add(Pick(random, "ghs_", "ghs_", "ghs", "Ghs_"));
                        pieces.Add(Noisy(random, "0123456789", "x", random.Next(4) == 0 ? random.Next(18, 23) : random.Next(1, 6)));
                        pieces.Add(Pick(random, "_", "_", "_", "-"));
                        pieces.Add(Noisy(random, "aZ09_-", ".", random.Next(4) == 0 ? random.Next(254, 259) : random.Next(6, 40)));
                        pieces.Add(".");
                        pieces.Add(Noisy(random, "aZ09_-", ".", random.Next(2) == 0 ? random.Next(990, 1030) : random.Next(6, 30)));
                        pieces.Add(Pick(random, ".", ".", ".", ".."));
                        pieces.Add(Noisy(random, "aZ09_-", ".", random.Next(2) == 0 ? random.Next(990, 1030) : random.Next(6, 30)));
                    }

                    pieces.Add(Pick(random, "", " ", "\"", "'", "`", ";", ",", "&", "?", "#", "\\n", "\\r", "\\t", "x", ".", "\u00E9", "\n"));
                    inputs.Add(Mutate(random, pieces));
                }

                break;
        }

        return inputs;
    }

    private static string Pick(Random random, params string[] choices) => choices[random.Next(choices.Length)];

    // A length near zero, or near the bound of the repeat that holds it.
    private static int Length(Random random, int bound) =>
        random.Next(3) == 0 ? Math.Max(0, bound + random.Next(-2, 3)) : random.Next(0, 8);

    // Text from the alphabet, where a quarter of the strings have one character from the noise instead.
    private static string Noisy(Random random, string alphabet, string noise, int length)
    {
        char[] text = RandomText(random, alphabet, length).ToCharArray();
        if (length != 0 && random.Next(4) == 0)
        {
            text[random.Next(length)] = noise[random.Next(noise.Length)];
        }

        return new string(text);
    }

    // Joins the pieces, and in half the inputs drops, repeats, or breaks one piece with a byte that is not valid UTF-8.
    private static byte[] Mutate(Random random, List<string> pieces)
    {
        var input = new List<byte>();
        int mutated = random.Next(2) == 0 ? random.Next(pieces.Count) : -1;
        int mutation = random.Next(4);
        for (int index = 0; index < pieces.Count; index++)
        {
            byte[] piece = Encoding.UTF8.GetBytes(pieces[index]);
            if (index != mutated)
            {
                input.AddRange(piece);
                continue;
            }

            switch (mutation)
            {
                case 0:
                    break;
                case 1:
                    input.AddRange(piece);
                    input.AddRange(piece);
                    break;
                case 2:
                    input.Add(0xFF);
                    input.AddRange(piece);
                    break;
                default:
                    input.AddRange(piece);
                    input.Add(0xC3);
                    break;
            }
        }

        return [.. input];
    }

    private static string RandomText(Random random, string alphabet, int length)
    {
        return string.Create(length, (random, alphabet), static (span, state) =>
        {
            for (int index = 0; index < span.Length; index++)
            {
                span[index] = state.alphabet[state.random.Next(state.alphabet.Length)];
            }
        });
    }

    // Successive non-overlapping matches with their secret group, as the scanner walks a rule's matches.
    private static string FindAll(ByteRegex regex, byte[] input)
    {
        var result = new StringBuilder();
        int position = 0;
        while (position <= input.Length && regex.FindCaptures(input, position) is ByteRegexCaptures captures)
        {
            ByteRegexMatch match = captures.GetGroup(0)!.Value;
            ByteRegexMatch? secret = captures.GroupCount > 1 ? captures.GetGroup(1) : null;
            result.Append(match.Start).Append('-').Append(match.End).Append(':')
                .Append(secret?.Start ?? -1).Append('-').Append(secret?.End ?? -1).Append(' ');
            position = match.End > match.Start ? match.End : match.End + 1;
        }

        return result.ToString();
    }

    private static GoRegexp Compile(string pattern)
    {
        GoRegexp? regexp = GoRegexp.Compile(Encoding.ASCII.GetBytes(pattern), out GoRegexpSyntaxError? error);
        Assert.IsNull(error, pattern);
        return regexp!;
    }

    private static string Format(int[][]? matches) =>
        matches is null ? string.Empty : string.Join(' ', matches.Select(static match => string.Join(',', match)));
}
