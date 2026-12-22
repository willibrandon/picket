using Picket.Compat;
using Picket.Engine;
using Picket.Rules;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests native rule hardening derived from upstream false-positive reports.
/// </summary>
[TestClass]
public sealed class NativeRuleHardeningTests
{
    private const string SquareBase64LikeMimeSample =
        "mJeJ0b3bVQZu6P8AUEsHCFDBu3Q+EAAAWRAAAFBLAwQUAAgICAAYZxlbAAAAAAAAAAAAAAAAEwAA";
    private const string VueAttributeSample =
        "<my-custom-component v-model=\"anyValWithKeyInside\" :followed-by-a-dynamic-attributes-with-at-least-two-dashes=\"true\" />";

    /// <summary>
    /// Verifies native randomness filtering rejects a base64-like MIME fragment matched by the Square rule.
    /// </summary>
    [TestMethod]
    public void NativeSquareRuleRejectsBase64LikeMimeFragment()
    {
        IReadOnlyList<Finding> strictFindings = ScanStrictRule("square-access-token", SquareBase64LikeMimeSample);
        IReadOnlyList<Finding> nativeFindings = ScanNativeRule("square-access-token", SquareBase64LikeMimeSample);

        Assert.IsNotEmpty(strictFindings);
        Assert.IsEmpty(nativeFindings);
    }

    /// <summary>
    /// Verifies current strict and native generic rules reject the reported Vue attribute false positive.
    /// </summary>
    [TestMethod]
    public void GenericRulesRejectVueAttributeName()
    {
        IReadOnlyList<Finding> strictFindings = ScanStrictRule("generic-api-key", VueAttributeSample);
        IReadOnlyList<Finding> nativeFindings = ScanNativeRule("generic-api-key", VueAttributeSample);

        Assert.IsEmpty(strictFindings);
        Assert.IsEmpty(nativeFindings);
    }

    /// <summary>
    /// Verifies the native generic rule covers modern assignment forms without changing strict compatibility.
    /// </summary>
    /// <param name="input">The source text to scan.</param>
    [TestMethod]
    [DataRow("secret                         = \"A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\"")]
    [DataRow("my_secret: str = \"A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\"")]
    [DataRow("my_secret: SecretStr = SecretStr(\"A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\")")]
    [DataRow("pword = \"A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\"")]
    public void NativeGenericRuleCoversModernAssignments(string input)
    {
        IReadOnlyList<Finding> strictFindings = ScanStrictRule("generic-api-key", input);
        IReadOnlyList<Finding> nativeFindings = ScanNativeRule("generic-api-key", input);

        Assert.IsEmpty(strictFindings);
        Assert.HasCount(1, nativeFindings);
        Assert.AreEqual("A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH", nativeFindings[0].Secret);
    }

    /// <summary>
    /// Verifies that the native generic rule ends a value only where the Gitleaks generic rule does.
    /// </summary>
    /// <param name="terminator">The text after the value.</param>
    /// <remarks>
    /// Gitleaks ends the value at a quote, a backtick, whitespace, a semicolon, an escaped <c>\n</c> or <c>\r</c>, or the
    /// end of the input. Picket also accepted <c>)</c> and <c>]</c>, which reported code such as
    /// <c>keyData == Keys.NumPad0)</c>. Reported in the review of https://github.com/willibrandon/picket/pull/70.
    /// </remarks>
    [TestMethod]
    [DataRow("")]
    [DataRow("\"")]
    [DataRow("'")]
    [DataRow("`")]
    [DataRow(" ")]
    [DataRow("\t")]
    [DataRow(";")]
    [DataRow("\\n")]
    [DataRow("\\r")]
    [DataRow(")")]
    [DataRow("]")]
    [DataRow("}")]
    [DataRow(",")]
    [DataRow(">")]
    public void NativeGenericRuleEndsValuesWhereGitleaksDoes(string terminator)
    {
        string input = "api_key = A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH" + terminator;

        IReadOnlyList<Finding> strictFindings = ScanStrictRule("generic-api-key", input);
        IReadOnlyList<Finding> nativeFindings = ScanNativeRule("generic-api-key", input);

        Assert.HasCount(strictFindings.Count, nativeFindings);
        if (nativeFindings.Count != 0)
        {
            Assert.AreEqual(strictFindings[0].Secret, nativeFindings[0].Secret);
        }
    }

    /// <summary>
    /// Verifies that the native generic rule does not report a value followed by a closing parenthesis or bracket.
    /// </summary>
    /// <param name="input">The line to scan.</param>
    /// <remarks>
    /// The second line is a base64-decoded line from a serialized object in a .resx file; each 80-character line is
    /// decoded on its own, so a decoded line can start inside a .NET generic type name. Reported in the review of
    /// https://github.com/willibrandon/picket/pull/70.
    /// </remarks>
    [TestMethod]
    [DataRow("if (keyData == Keys.NumPad0)")]
    [DataRow("ublicKeyToken=b77a5c561934e089]], mscorlib, Version=4.0.0.0,")]
    [DataRow("my_secret = (A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH)")]
    public void NativeGenericRuleRejectsValueBeforeClosingDelimiter(string input)
    {
        IReadOnlyList<Finding> strictFindings = ScanStrictRule("generic-api-key", input);
        IReadOnlyList<Finding> nativeFindings = ScanNativeRule("generic-api-key", input);

        Assert.IsEmpty(strictFindings);
        Assert.IsEmpty(nativeFindings);
    }

    /// <summary>
    /// Verifies that the native generic rule reads a decoded C# string concatenation as one quoted literal, so a joined
    /// value in parentheses is reported while code before a closing parenthesis is not, and that the first literal is not
    /// reported again on its own.
    /// </summary>
    [TestMethod]
    public void NativeGenericRuleReportsJoinedConcatenationOnce()
    {
        const string input =
            "static string apiKey = \"A7f9Q2v8Lm4Kx6\" + \"Np3Rt5Yw7Bc9De1FgH\";\n" +
            "static string otherKey = (\"B8g0R3w9Mn5Ly7\" + \"Oq4Su6Zx8Cd0Ef2GhJ\");\n" +
            "static string thirdKey = string.Concat(\"C9h1S4x0No6Mz8\", \"Pr5Tv7Ay9De1Fg3HiK\");\n" +
            "if (keyData == Keys.NumPad0) { }\n";
        SecretRule rule = PicketConfigLoader.LoadDefaultRuleSet().Rules.Single(
            rule => rule.Id.Equals("generic-api-key", StringComparison.Ordinal));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(input),
            "Keys.cs",
            new RuleSet([rule]),
            enableCSharpStringConcatenation: true)
        {
            EnableNativeDetectors = true,
            EnableNativeDecoding = true,
            EnableRandomnessScoring = true,
        });

        string[] expected =
        [
            "A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH",
            "B8g0R3w9Mn5Ly7Oq4Su6Zx8Cd0Ef2GhJ",
            "C9h1S4x0No6Mz8Pr5Tv7Ay9De1Fg3HiK",
        ];
        CollectionAssert.AreEquivalent(expected, findings.Select(static finding => finding.Secret).ToArray());
    }

    /// <summary>
    /// Verifies documented client-side keys are suppressed only by the native profile.
    /// </summary>
    /// <param name="input">The public-key assignment.</param>
    [TestMethod]
    [DataRow("SUPABASE_PUBLISHABLE_KEY = \"sb_publishable_7Gk2Vm9Qp4Rx8Ts3Yw6Nc1Hd\"")]
    [DataRow("STRIPE_PUBLISHABLE_KEY = \"pk_live_7Gk2Vm9Qp4Rx8Ts3Yw6Nc1Hd\"")]
    [DataRow("STRIPE_PUBLISHABLE_KEY = \"pk_test_7Gk2Vm9Qp4Rx8Ts3Yw6Nc1Hd\"")]
    public void NativeGenericRuleSuppressesDocumentedPublicKeys(string input)
    {
        IReadOnlyList<Finding> strictFindings = ScanStrictRule("generic-api-key", input);
        IReadOnlyList<Finding> nativeFindings = ScanNativeRule("generic-api-key", input);

        Assert.HasCount(1, strictFindings);
        Assert.IsEmpty(nativeFindings);
    }

    /// <summary>
    /// Verifies the Supabase secret-key counterpart remains reportable.
    /// </summary>
    [TestMethod]
    public void NativeGenericRuleDoesNotSuppressSupabaseSecretKey()
    {
        const string input = "SUPABASE_SECRET_KEY = \"sb_secret_7Gk2Vm9Qp4Rx8Ts3Yw6Nc1Hd\"";

        IReadOnlyList<Finding> findings = ScanNativeRule("generic-api-key", input);

        Assert.HasCount(1, findings);
        Assert.AreEqual("sb_secret_7Gk2Vm9Qp4Rx8Ts3Yw6Nc1Hd", findings[0].Secret);
    }

    /// <summary>
    /// Verifies Cargo checksum suppression requires the checksum file path.
    /// </summary>
    [TestMethod]
    public void NativeGenericRuleSuppressesCargoChecksumOnlyInChecksumFile()
    {
        const string input = "{\"files\":{\"api_key\":\"7f4a9c2e8b6d1f305a7c9e2b4d6f8a1c3e5b7d9f2a4c6e8b1d3f5a7c9e2b4d6f\"}}";

        IReadOnlyList<Finding> cargoFindings = ScanNativeRule(
            "generic-api-key",
            input,
            "vendor/package/.cargo-checksum.json");
        IReadOnlyList<Finding> ordinaryFindings = ScanNativeRule(
            "generic-api-key",
            input,
            "fixture.json");

        Assert.IsEmpty(cargoFindings);
        Assert.HasCount(1, ordinaryFindings);
    }

    /// <summary>
    /// Verifies Cargo files are not ignored as a class.
    /// </summary>
    [TestMethod]
    public void NativeGenericRuleStillFindsCredentialInCargoManifest()
    {
        const string input = "api_key = \"A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\"";

        IReadOnlyList<Finding> findings = ScanNativeRule(
            "generic-api-key",
            input,
            "Cargo.toml");

        Assert.HasCount(1, findings);
    }

    /// <summary>
    /// Verifies complete template references in Kubernetes Secret values are suppressed.
    /// </summary>
    [TestMethod]
    public void NativeKubernetesRuleSuppressesTemplateReference()
    {
        const string input = "apiVersion: v1\nkind: Secret\nstringData:\n  password: \"{{ .credential }}\"\n";

        IReadOnlyList<Finding> findings = ScanNativeRule("picket-kubernetes-secret", input, "secret.yaml");

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies a Kubernetes ExternalSecret template is not treated as an embedded Secret.
    /// </summary>
    [TestMethod]
    public void NativeKubernetesRuleRejectsExternalSecretResource()
    {
        const string input = "apiVersion: external-secrets.io/v1\nkind: ExternalSecret\nspec:\n  target:\n    template:\n      data:\n        password: \"{{ .credential }}\"\n";

        IReadOnlyList<Finding> findings = ScanNativeRule("picket-kubernetes-secret", input, "external-secret.yaml");

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies concrete Kubernetes Secret values remain reportable.
    /// </summary>
    [TestMethod]
    public void NativeKubernetesRuleStillFindsConcreteValue()
    {
        const string input = "apiVersion: v1\nkind: Secret\nstringData:\n  password: \"A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\"\n";

        IReadOnlyList<Finding> findings = ScanNativeRule("picket-kubernetes-secret", input, "secret.yaml");

        Assert.HasCount(1, findings);
        Assert.AreEqual("A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH", findings[0].Secret);
    }

    /// <summary>
    /// Verifies generated passwords remain detectable when they contain an inherited stopword.
    /// </summary>
    [TestMethod]
    public void NativeGeneratedPasswordRuleFindsValueContainingStopword()
    {
        const string input = "password = \"A7f9Q2hook8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\"";

        IReadOnlyList<Finding> strictFindings = ScanStrictRule("generic-api-key", input);
        IReadOnlyList<Finding> nativeFindings = ScanNativeRule("picket-generated-password", input);

        Assert.IsEmpty(strictFindings);
        Assert.HasCount(1, nativeFindings);
        Assert.AreEqual("A7f9Q2hook8Lm4Kx6Np3Rt5Yw7Bc9De1FgH", nativeFindings[0].Secret);
    }

    /// <summary>
    /// Verifies generated passwords may contain punctuation outside the generic rule alphabet.
    /// </summary>
    [TestMethod]
    public void NativeGeneratedPasswordRuleFindsValueContainingPunctuation()
    {
        const string input = "databasePassword: \"G7!qZ@2#vN$8%kR^4&mT*9?xP\"";

        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input);

        Assert.HasCount(1, findings);
        Assert.AreEqual("G7!qZ@2#vN$8%kR^4&mT*9?xP", findings[0].Secret);
    }

    /// <summary>
    /// Verifies the embedded prefilter preserves the detector's bounded aligned-assignment support.
    /// </summary>
    [TestMethod]
    public void NativeGeneratedPasswordRuleFindsAlignedAssignment()
    {
        const string input = "password                               = \"A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH\"";

        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input);

        Assert.HasCount(1, findings);
        Assert.AreEqual("A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH", findings[0].Secret);
    }

    /// <summary>
    /// Verifies low-randomness prose and indirections remain suppressed.
    /// </summary>
    /// <param name="input">The password assignment to scan.</param>
    [TestMethod]
    [DataRow("password = \"correct horse battery staple\"")]
    [DataRow("password = \"${DATABASE_PASSWORD}\"")]
    [DataRow("password = \"{{ .credential }}\"")]
    public void NativeGeneratedPasswordRuleRejectsNonGeneratedValues(string input)
    {
        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input);

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that a password key written inside a string literal is not read as an assignment of the code that
    /// follows the literal.
    /// </summary>
    /// <param name="input">The code line to scan.</param>
    /// <remarks>
    /// The quote after the key closes the literal, so the "value" is code such as <c> &amp; txtPwd.Text &amp; </c>.
    /// Found while adding regression tests for the review of https://github.com/willibrandon/picket/pull/70.
    /// </remarks>
    [TestMethod]
    [DataRow("cn.ConnectionString = \"Server=db;User ID=sa;Password=\" & txtPwd.Text & \";\"")]
    [DataRow("var cs = \"Server=db;User Id=sa;Password=\" + passwordTextBox.Text + \";\";")]
    [DataRow("var cs = \"Server=db;User Id=sa;Password='\" + passwordTextBox.Text + \"';\";")]
    public void NativeGeneratedPasswordRuleRejectsCodeBetweenLiterals(string input)
    {
        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input);

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that a generated password nested in a connection-string literal is still reported.
    /// </summary>
    [TestMethod]
    public void NativeGeneratedPasswordRuleFindsValueNestedInLiteral()
    {
        const string input = "var cs = \"Server=db;User Id=sa;Password='A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH';\";";

        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input);

        Assert.HasCount(1, findings);
        Assert.AreEqual("A7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgH", findings[0].Secret);
    }

    /// <summary>
    /// Verifies that an unquoted value starting with a member access in program source is not reported as a password.
    /// </summary>
    /// <param name="fileName">The source file name.</param>
    /// <param name="input">The code line to scan.</param>
    /// <remarks>
    /// The first row is from the review of https://github.com/willibrandon/picket/pull/70, where the rule reported
    /// <c>chkSameUID_PWD.Checked</c>.
    /// </remarks>
    [TestMethod]
    [DataRow("Form1.cs", "string destPassword = chkSameUID_PWD.Checked ? txtSourcePwd.Text.Trim() : txtDestPwd.Text.Trim();")]
    [DataRow("Form1.cs", "string destPassword = txtNewUID_PWD.Text;")]
    [DataRow("Form1.cs", "string destPassword = chkSameUID_PWD?.Checked;")]
    [DataRow("Form1.cs", "string destPassword = chkSameUID_PWD!.Checked;")]
    [DataRow("Form1.cpp", "std::string destPassword = chkSameUID_PWD->Checked;")]
    [DataRow("Form1.cpp", "auto destPassword = SameUID_PWD::Checked;")]
    [DataRow("notes.txt", "destPassword = chkSameUID_PWD.Checked")]
    public void NativeGeneratedPasswordRuleRejectsMemberAccessInCode(string fileName, string input)
    {
        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input, fileName);

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that a dotted value is still reported where it is literal text, in configuration files and inside a
    /// string literal in program source, and where a digit follows the dot, which no member name starts with.
    /// </summary>
    /// <param name="fileName">The source file name.</param>
    /// <param name="input">The line to scan.</param>
    /// <param name="expectedSecret">The expected password.</param>
    [TestMethod]
    [DataRow(".env", "DB_PASSWORD=Xk9.mQ2pLm4zR7", "Xk9.mQ2pLm4zR7")]
    [DataRow("appsettings.yml", "  password: Xk9.mQ2pLm4zR7", "Xk9.mQ2pLm4zR7")]
    [DataRow("app.properties", "db.password=aB3_dE5fG7hJ.kL9mN", "aB3_dE5fG7hJ.kL9mN")]
    [DataRow("Db.cs", "const string Connection = \"Server=db;User Id=app;Password=Xk9.mQ2pLm4zR7;\";", "Xk9.mQ2pLm4zR7")]
    [DataRow("Db.cs", "string destPassword = Xk9.4mQ2pLm4zR7;", "Xk9.4mQ2pLm4zR7")]
    public void NativeGeneratedPasswordRuleFindsDottedLiteralValue(string fileName, string input, string expectedSecret)
    {
        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input, fileName);

        Assert.HasCount(1, findings);
        Assert.AreEqual(expectedSecret, findings[0].Secret);
    }

    /// <summary>
    /// Verifies that the generated-password rule reads the value the strict password rule reads: an unquoted
    /// configuration value runs past a comma that does not start another <c>key=</c> pair and past a closing bracket
    /// outside a flow collection, and a string prefix or the call that receives the literal is not part of it.
    /// </summary>
    /// <param name="fileName">The source file name.</param>
    /// <param name="input">The line to scan.</param>
    /// <param name="expectedSecret">The expected password.</param>
    /// <remarks>
    /// The first row is from the review of https://github.com/willibrandon/picket/pull/70, where the rule reported
    /// <c>Xk9mQ2pLm4zR7aBq</c>.
    /// </remarks>
    [TestMethod]
    [DataRow("prod.env", "DB_PASSWORD=Xk9mQ2pLm4zR7aBq,Wv3", "Xk9mQ2pLm4zR7aBq,Wv3")]
    [DataRow("redis.yml", "connection: db=0,password=Xk9mQ2pLm4zR7aBq,host=redis-server.local,port=6380", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("prod.env", "DB_PASSWORD=Xk9mQ2pLm4zR7aBq}Wv3", "Xk9mQ2pLm4zR7aBq}Wv3")]
    [DataRow("vars.yml", "db: {user: app, password: Xk9mQ2pLm4zR7aBq}", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("vars.yml", "users: [{name: app, password: Xk9mQ2pLm4zR7aBq}, {name: ci}]", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("deploy.sh", "PASSWORD=Xk9mQ2pLm4zR7aBq\\nUSER=app", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("Program.cs", "var password = @\"Xk9mQ2pLm4zR7aBq\";", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("settings.py", "password = rb'Xk9mQ2pLm4zR7aBq'", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("settings.py", "password = SecretStr(\"Xk9mQ2pLm4zR7aBq\")", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("Db.cs", "string destPassword = Xk9.4mQ2pLm4zR7,", "Xk9.4mQ2pLm4zR7")]
    public void NativeGeneratedPasswordRuleReadsValueAsPasswordLiteralRuleDoes(
        string fileName,
        string input,
        string expectedSecret)
    {
        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input, fileName);

        Assert.HasCount(1, findings, string.Join('\n', findings.Select(static finding => finding.Secret)));
        Assert.AreEqual(expectedSecret, findings[0].Secret);
    }

    /// <summary>
    /// Verifies that an interpolated string with a hole is a template, not a generated password.
    /// </summary>
    /// <param name="fileName">The source file name.</param>
    /// <param name="input">The line to scan.</param>
    [TestMethod]
    [DataRow("Program.cs", "var password = $\"{prefix}Xk9mQ2pLm4zR7aBq\";")]
    [DataRow("settings.py", "password = f\"{prefix}Xk9mQ2pLm4zR7aBq\"")]
    public void NativeGeneratedPasswordRuleRejectsInterpolatedTemplate(string fileName, string input)
    {
        IReadOnlyList<Finding> findings = ScanNativeRule("picket-generated-password", input, fileName);

        Assert.IsEmpty(findings, string.Join('\n', findings.Select(static finding => finding.Secret)));
    }

    /// <summary>
    /// Verifies that native default scans report a Google API key once, under the native rule, while strict
    /// compatibility keeps the Gitleaks rule.
    /// </summary>
    /// <remarks>
    /// Native defaults reported the same span under both <c>gcp-api-key</c> and <c>picket-google-api-key</c>.
    /// Reported in the review of https://github.com/willibrandon/picket/pull/70.
    /// </remarks>
    [TestMethod]
    public void NativeDefaultReportsGoogleApiKeyOnce()
    {
        string input = "const string MapsKey = \"" + string.Concat("AIza", "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyV") + "\";";

        IReadOnlyList<Finding> nativeFindings = ScanRuleSet(PicketConfigLoader.LoadDefaultRuleSet(), input);
        IReadOnlyList<Finding> strictFindings = ScanRuleSet(GitleaksConfigLoader.LoadDefaultRuleSet(), input);

        Assert.HasCount(1, nativeFindings);
        Assert.AreEqual("picket-google-api-key", nativeFindings[0].RuleID);
        Assert.HasCount(1, strictFindings);
        Assert.AreEqual("gcp-api-key", strictFindings[0].RuleID);
        Assert.AreEqual(strictFindings[0].Secret, nativeFindings[0].Secret);
    }

    private static IReadOnlyList<Finding> ScanRuleSet(RuleSet ruleSet, string input)
    {
        bool native = ruleSet.Rules.Any(static rule => rule.RulePack.Length != 0);
        return SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(input),
            "Maps.cs",
            CompiledRuleSet.Compile(ruleSet),
            maxDecodeDepth: 0)
        {
            EnableNativeDetectors = native,
            EnableNativePredicates = native,
            EnableRandomnessScoring = native,
        });
    }

    private static IReadOnlyList<Finding> ScanNativeRule(
        string ruleId,
        string input,
        string fileName = "fixture.txt")
    {
        SecretRule rule = PicketConfigLoader.LoadDefaultRuleSet().Rules.Single(
            rule => rule.Id.Equals(ruleId, StringComparison.Ordinal));
        return Scan(rule, input, fileName, enableRandomnessScoring: true);
    }

    private static IReadOnlyList<Finding> ScanStrictRule(string ruleId, string input)
    {
        SecretRule rule = GitleaksConfigLoader.LoadDefaultRuleSet().Rules.Single(
            rule => rule.Id.Equals(ruleId, StringComparison.Ordinal));
        return Scan(rule, input, "fixture.txt", enableRandomnessScoring: false);
    }

    private static IReadOnlyList<Finding> Scan(
        SecretRule rule,
        string input,
        string fileName,
        bool enableRandomnessScoring)
    {
        return SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(input),
            fileName,
            new RuleSet([rule]),
            maxDecodeDepth: 0)
        {
            EnableNativeDetectors = rule.Detector.Length != 0,
            EnableRandomnessScoring = enableRandomnessScoring,
        });
    }
}
