using Picket.Compat;
using Picket.Engine;
using Picket.Rules;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests the strict-pack password literal, obfuscated credential, and connection-string rules.
/// </summary>
/// <remarks>
/// Issue examples come from https://github.com/willibrandon/picket/issues/69.
/// </remarks>
[TestClass]
public sealed class NativeCredentialLiteralDetectorTests
{
    private const string GenericPasswordRuleId = "picket-strict-generic-password";
    private const string ObfuscatedCredentialRuleId = "picket-strict-obfuscated-credential";
    private const string ConnectionStringRuleId = "picket-strict-connection-string-password";

    private static readonly Lazy<CompiledRuleSet> s_strictRules = new(
        static () => CompiledRuleSet.Compile(PicketConfigLoader.LoadBuiltInRulePack(PicketRulePackNames.Strict)));

    private static readonly Lazy<CompiledRuleSet> s_defaultAndStrictRules = new(static () =>
    {
        RuleSet defaultRules = PicketConfigLoader.LoadDefaultRuleSet();
        RuleSet strictRules = PicketConfigLoader.LoadBuiltInRulePack(PicketRulePackNames.Strict);
        return CompiledRuleSet.Compile(new RuleSet(
            [.. defaultRules.Rules, .. strictRules.Rules],
            [.. defaultRules.Allowlists, .. strictRules.Allowlists]));
    });

    /// <summary>
    /// Verifies that the strict pack wires its literal rules to the built-in detectors.
    /// </summary>
    [TestMethod]
    public void EmbeddedStrictRulesUseCredentialLiteralDetectors()
    {
        RuleSet strict = PicketConfigLoader.LoadBuiltInRulePack(PicketRulePackNames.Strict);
        SecretRule password = strict.Rules.Single(static rule => rule.Id == GenericPasswordRuleId);
        SecretRule obfuscated = strict.Rules.Single(static rule => rule.Id == ObfuscatedCredentialRuleId);

        Assert.AreEqual(PicketBuiltInDetectorNames.PasswordLiteral, password.Detector);
        Assert.AreEqual("medium", password.Confidence);
        Assert.AreEqual(0, password.RandomnessThreshold);
        Assert.AreEqual(PicketBuiltInDetectorNames.ObfuscatedCredential, obfuscated.Detector);
        Assert.AreEqual(PicketRulePackNames.Strict, obfuscated.RulePack);
        Assert.IsTrue(PicketBuiltInDetectorNames.IsKnown(PicketBuiltInDetectorNames.PasswordLiteral));
        Assert.IsTrue(PicketBuiltInDetectorNames.IsKnown(PicketBuiltInDetectorNames.ObfuscatedCredential));
    }

    /// <summary>
    /// Verifies that password literals are found across code and configuration assignment shapes.
    /// </summary>
    /// <param name="fileName">The source file name, which selects code or configuration syntax.</param>
    /// <param name="input">The source text.</param>
    /// <param name="secret">The expected password.</param>
    [TestMethod]
    [DataRow("ShortPasswords.cs", "var password = \"63av7EX\";", "63av7EX")]
    [DataRow("ShortPasswords.cs", "string ftpPassword = \"GiWJLp0b\";", "GiWJLp0b")]
    [DataRow("ShortPasswords.cs", "private const string RolePassword = \"dgld2\";", "dgld2")]
    [DataRow("Punct.cs", "private const string SERVICE_PWD = \"ubmc*JWRB#rYaN#yRH\";", "ubmc*JWRB#rYaN#yRH")]
    [DataRow("Options.cs", "public string Password { get; set; } = \"GiWJLp0b\";", "GiWJLp0b")]
    [DataRow("Program.cs", "var credential = new NetworkCredential(userName: \"app\", password: \"GiWJLp0b\");", "GiWJLp0b")]
    [DataRow("Repository.cs", "command.Parameters.AddWithValue(\"@Password\", \"GiWJLp0b\");", "GiWJLp0b")]
    [DataRow("Module.vb", "Dim password As String = \"GiWJLp0b\"", "GiWJLp0b")]
    [DataRow("main.go", "var dbPassword string = \"GiWJLp0b\"", "GiWJLp0b")]
    [DataRow("main.go", "password := \"GiWJLp0b\"", "GiWJLp0b")]
    [DataRow("settings.py", "DB_PASSWORD: str = \"GiWJLp0b\"", "GiWJLp0b")]
    [DataRow("settings.py", "DB_PASSWORD: Union[str, bytes] = \"GiWJLp0b\"", "GiWJLp0b")]
    [DataRow("db.py", "def connect(host: str, password: str = \"GiWJLp0b\", charset = \"utf8mb4\"):", "GiWJLp0b")]
    [DataRow("db.ts", "function connect(password: Map<string, string> | string = \"GiWJLp0b\") {}", "GiWJLp0b")]
    [DataRow("Db.kt", "fun connect(password: String? = \"GiWJLp0b\", cipher: String = \"aes256gcm\") {}", "GiWJLp0b")]
    [DataRow("client.py", "connect(user=\"app\", password=\"GiWJLp0b\")", "GiWJLp0b")]
    [DataRow("client.ts", "const options = { password: 'GiWJLp0b' };", "GiWJLp0b")]
    [DataRow("wp-config.php", "define('DB_PASSWORD', 'GiWJLp0b');", "GiWJLp0b")]
    [DataRow("config.h", "#define DB_PASSWORD \"GiWJLp0b\"", "GiWJLp0b")]
    [DataRow("init.sql", "CREATE ROLE app LOGIN PASSWORD 'GiWJLp0b';", "GiWJLp0b")]
    [DataRow("init.sql", "CREATE LOGIN app WITH PASSWORD = N'GiWJLp0b';", "GiWJLp0b")]
    [DataRow("appsettings.json", "{ \"Smtp\": { \"Password\": \"GiWJLp0b\" } }", "GiWJLp0b")]
    [DataRow("app.config", "<add key=\"SmtpPassword\" value=\"GiWJLp0b\" />", "GiWJLp0b")]
    [DataRow("NuGet.Config", "<add key=\"ClearTextPassword\" value=\"GiWJLp0b\" />", "GiWJLp0b")]
    [DataRow("settings.xml", "<server><password>GiWJLp0b</password></server>", "GiWJLp0b")]
    [DataRow(".env", "DB_PASSWORD=GiWJLp0b", "GiWJLp0b")]
    [DataRow(".env.production", "export SMTP_PASS=GiWJLp0b # rotated", "GiWJLp0b")]
    [DataRow("application.yml", "spring:\n  datasource:\n    password: GiWJLp0b\n", "GiWJLp0b")]
    [DataRow("application.properties", "spring.datasource.password=GiWJLp0b", "GiWJLp0b")]
    [DataRow("deploy.sh", "export PGPASSWORD='GiWJLp0b'", "GiWJLp0b")]
    [DataRow("Program.cs", "var password = \"+R2lXSkxwMGI+\";", "+R2lXSkxwMGI+")]
    [DataRow("application.properties", "db2.password=mY5ecureP4ss\\nndb.password=other", "mY5ecureP4ss")]
    [DataRow(
        "Crypto.cs",
        "client.ClientCredentials.Windows.ClientCredential.Password = Crypto.ShiftStringOut(\"Kq7#xW2p\");",
        "Kq7#xW2p")]
    [DataRow(
        "Crypto.cs",
        "var builder = new FbConnectionStringBuilder { UserID = \"sysdba\", Password = Crypto.ShiftStringOut(\"Rm4$tZ9e\"), };",
        "Rm4$tZ9e")]
    [DataRow("Program.cs", "var password = new SecureText(\"Kq7#xW2p\");", "Kq7#xW2p")]
    [DataRow("Program.cs", "var password = \"TopSecret#2025\";", "TopSecret#2025")]
    [DataRow("Program.cs", "var password = \"{Xk9#mQ2p}\";", "{Xk9#mQ2p}")]
    [DataRow("Db.cs", "var connection = \"Host=db;Password='Xk9#mQ2p';\";", "Xk9#mQ2p")]
    [DataRow("odbc.ini", "PWD={Xk9#mQ2p}", "{Xk9#mQ2p}")]
    [DataRow("Vulnerable.java", "private static String passwd = new String(\"9043hfdlasf023\");", "9043hfdlasf023")]
    [DataRow("Archive.cs", "string password = \"Zip64Password!\";", "Zip64Password!")]
    [DataRow("Vault.cs", "var password = \"Secur3Vault#77\";", "Secur3Vault#77")]
    [DataRow("Settings.cs", "string password = \"s3cr3tp@ssw0rd\";", "s3cr3tp@ssw0rd")]
    [DataRow(".env", "AZURE_SQL_PASSWORD=MyStr0ngP@ssword!", "MyStr0ngP@ssword!")]
    [DataRow("Settings.cs", "password = \"super$ecret\"", "super$ecret")]
    [DataRow("redis.yml", "connection: db=0,password=Kq7xW2pLm9,host=redis-server.local,port=6380", "Kq7xW2pLm9")]
    public void PasswordLiteralDetectorFindsLiteralAssignments(string fileName, string input, string secret)
    {
        IReadOnlyList<Finding> findings = ScanStrict(fileName, input);

        Finding finding = findings.Single(static finding => finding.RuleID == GenericPasswordRuleId);
        Assert.AreEqual(secret, finding.Secret);
        Assert.Contains("password-literal", finding.Tags);
    }

    /// <summary>
    /// Verifies that code expressions, references, templates, samples, and prose are not password literals.
    /// </summary>
    /// <param name="fileName">The source file name, which selects code or configuration syntax.</param>
    /// <param name="input">The source text.</param>
    [TestMethod]
    [DataRow("CodeNotSecrets.cs", "private static string password = string.Empty;")]
    [DataRow("CodeNotSecrets.cs", "conn.Password = Secrets.Decrypt(settings[\"DbPassword\"]);")]
    [DataRow("CodeNotSecrets.cs", "builder.Password = m_password;")]
    [DataRow("CodeNotSecrets.cs", "password = txtPassword.Text.Trim();")]
    [DataRow("CodeNotSecrets.cs", "appConn.Password = credentials.ApplicationPassword;")]
    [DataRow("CodeNotSecrets.cs", "var connection = new Connection { Password = options.Password, };")]
    [DataRow("CodeNotSecrets.cs", "if (password == null) { throw new ArgumentNullException(\"password cannot be null.\"); }")]
    [DataRow("Login.cs", "if (password == \"GiWJLp0b\") { }")]
    [DataRow("Program.cs", "var password = \"Gi4WJ\" + suffix;")]
    [DataRow("Program.cs", "var password = $\"{prefix}GiWJLp0b\";")]
    [DataRow("settings.py", "password = os.environ[\"DB_PASSWORD\"]")]
    [DataRow("settings.py", "password = GiWJLp0b")]
    [DataRow("client.ts", "password: string;")]
    [DataRow("db.py", "def connect(host: str, password: str, charset = \"utf8mb4\"):")]
    [DataRow("db.py", "def connect(password: Dict[str, str], charset = \"utf8mb4\"):")]
    [DataRow("db.ts", "function connect(password: string, cipher = \"aes256gcm\") {}")]
    [DataRow("db.ts", "constructor(private password: Map<string, string>, cipher = \"aes256gcm\") {}")]
    [DataRow("Db.kt", "fun connect(password: String, cipher: String = \"aes256gcm\") {}")]
    [DataRow("Docs.cs", "/// pass in an actual property name and value, as in Properties=\"Configuration=Debug\"")]
    [DataRow("Docs.cs", "/// Pass an explicit <see cref=\"IEnvironmentVariableReader\"/> to override.")]
    [DataRow("PostgresErrorCodes.cs", "public const string InvalidPassword = \"28P01\";")]
    [DataRow("TestConfiguration.cs", "public const string NtlmPassword = \"ntlm_password\";")]
    [DataRow("FtpControlStream.cs", "password = \"anonymous@\";")]
    [DataRow("Users.cs", "password = \"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy\";")]
    [DataRow("Settings.cs", "Password = \"********\";")]
    [DataRow("Settings.cs", "Password = \"P@ssw0rd123\";")]
    [DataRow("Settings.cs", "Password = \"<your-password>\";")]
    [DataRow("Settings.cs", "Password = \"DB_PASSWORD\";")]
    [DataRow("Settings.cs", "Password = \"app.settings.value\";")]
    [DataRow("strings.json", "\"password\": \"Passwort\"")]
    [DataRow("strings.json", "\"password\": \"Mot de passe\"")]
    [DataRow("package.nls.json", "\"config.useIntegratedAskPass\": \"Controls whether GIT_ASKPASS should be overwritten.\"")]
    [DataRow("docker-compose.yml", "PGADMIN_DEFAULT_PASSWORD: ${PGADMIN_DEFAULT_PASSWORD:-admin}")]
    [DataRow("application.yml", "password: !vault |")]
    [DataRow("application.yml", "password: \"{{ vault_db_password }}\"")]
    [DataRow("application.yml", "password: GiWJLp0b and more words")]
    [DataRow("app.config", "<add key=\"Password\" value=\"\" />")]
    [DataRow("handler.py", "password = request.form['password']")]
    [DataRow("handler.js", "var _password = \"+new Buffer(\" + value + \")\";")]
    [DataRow("handler.js", "url = 'password=' + pw + '&user=' + user;")]
    [DataRow("Code.cs", "var cs = \"Server=db;User Id=sa;Password='\" + pwd + \"';\";")]
    [DataRow("Code.vb", "cn.ConnectionString = \"Server=db;User ID=sa;Password=\" & txtPwd.Text & \";\"")]
    [DataRow("code.py", "print(\"Password:\", user[\"pw\"])")]
    [DataRow("code.php", "$dsn = \"mysql:host=db;password=\" . $pwd . \";\";")]
    [DataRow("Docs.xml", "<summary>Looks up a localized string similar to password=,pwd=.</summary>")]
    [DataRow("Settings.cs", "password = GetSetting(\"smtp1\");")]
    [DataRow("Settings.cs", "password = Environment.GetEnvironmentVariable(\"SmtpPwd1\");")]
    [DataRow("Settings.cs", "password = T(\"Kq7#xW2p\");")]
    [DataRow("Settings.cs", "password = Obfuscator.Decode(encodedPassword);")]
    [DataRow("Settings.cs", "Password = \"your_password_here\";")]
    [DataRow("Settings.cs", "Password = \"MySecretPassword!\";")]
    [DataRow("Settings.cs", "Password = \"ExamplePass1\";")]
    [DataRow("Settings.cs", "Password = \"{DbPassword}\";")]
    [DataRow("app.js", "this.addPassword = '#add-password';")]
    [DataRow("rules.json", "\"password\": \"&lt;YOURPASSWORD&gt;\"")]
    [DataRow("policy.tf", "IAMUserChangePassword = \"arn:aws:iam::aws:policy/IAMUserChangePassword\"")]
    [DataRow("redis.yml", "- \"<Redis(<SSLConnection(db=0,password=EXAMPLEsecretKey123,host=redis-server.local,port=6380)>)>\"")]
    public void PasswordLiteralDetectorRejectsExpressionsReferencesAndSamples(string fileName, string input)
    {
        IReadOnlyList<Finding> findings = ScanStrict(fileName, input);

        Assert.IsEmpty(findings, string.Join('\n', findings.Select(static finding => $"{finding.RuleID}: {finding.Secret}")));
    }

    /// <summary>
    /// Verifies that unquoted values are literals only in configuration-style files.
    /// </summary>
    [TestMethod]
    public void PasswordLiteralDetectorReadsUnquotedValuesOnlyInConfiguration()
    {
        const string Input = "db_password = GiWJLp0b\n";

        Assert.IsEmpty(ScanStrict("settings.py", Input));
        Assert.AreEqual("GiWJLp0b", ScanStrict("settings.ini", Input).Single().Secret);
        Assert.AreEqual("GiWJLp0b", ScanStrict("config/Dockerfile", "ENV DB_PASSWORD=GiWJLp0b\n").Single().Secret);
        Assert.IsEmpty(ScanStrict(string.Empty, Input));
    }

    /// <summary>
    /// Verifies that the generic password rule defers to a specific rule that reports the same secret.
    /// </summary>
    [TestMethod]
    public void GenericPasswordRuleDefersToConnectionStringRule()
    {
        const string Input =
            "<add key=\"Default\" value=\"Data Source=db01;User ID=appuser;Password=nt4wNm;\" />";

        IReadOnlyList<Finding> findings = ScanStrict("app.config", Input);

        Finding finding = findings.Single();
        Assert.AreEqual(ConnectionStringRuleId, finding.RuleID);
        Assert.AreEqual("nt4wNm", finding.Secret);
    }

    /// <summary>
    /// Verifies that literals passed to decode, decrypt, and deobfuscation helpers are reported.
    /// </summary>
    /// <param name="fileName">The source file name.</param>
    /// <param name="input">The source text.</param>
    /// <param name="secret">The expected literal argument.</param>
    [TestMethod]
    [DataRow("Decode.cs", "client.Password = Obfuscator.Decode(\"GyHQrN+5P2\");", "GyHQrN+5P2")]
    [DataRow(
        "Punct.cs",
        "private static readonly string ClientSecret = Obfuscator.Decode(\"#mq#SccDvMs?tEE$p27xE&K#2dU=aoRBL4ud9Plk\");",
        "#mq#SccDvMs?tEE$p27xE&K#2dU=aoRBL4ud9Plk")]
    [DataRow("Program.cs", "var apiKey = Encoding.UTF8.GetString(Convert.FromBase64String(\"R2lXSkxwMGI=\"));", "R2lXSkxwMGI=")]
    [DataRow("Main.java", "String password = new String(Base64.getDecoder().decode(\"R2lXSkxwMGI=\"));", "R2lXSkxwMGI=")]
    [DataRow("client.py", "SECRET_KEY = base64.b64decode(\"R2lXSkxwMGI=\").decode()", "R2lXSkxwMGI=")]
    [DataRow("client.js", "const token = atob('R2lXSkxwMGI=');", "R2lXSkxwMGI=")]
    [DataRow("Crypto.cs", "var connectionString = await Vault.DecryptAsync(\"vGk3nX9qLm2\", key);", "vGk3nX9qLm2")]
    [DataRow("Crypto.cs", "var apiKey = Cipher.Decrypt(Encoding.UTF8.GetBytes(\"vGk3nX9qLm2\"));", "vGk3nX9qLm2")]
    public void ObfuscatedCredentialDetectorFindsHelperLiterals(string fileName, string input, string secret)
    {
        IReadOnlyList<Finding> findings = ScanStrict(fileName, input);

        Finding finding = findings.Single(static finding => finding.RuleID == ObfuscatedCredentialRuleId);
        Assert.AreEqual(secret, finding.Secret);
        Assert.Contains("obfuscated-literal", finding.Tags);
    }

    /// <summary>
    /// Verifies that lookups, variables, non-credential keys, and words are not obfuscated credentials.
    /// </summary>
    /// <param name="input">The source text.</param>
    [TestMethod]
    [DataRow("var password = Environment.GetEnvironmentVariable(\"DB_PASSWORD\");")]
    [DataRow("var clientSecret = Decoder.Instance.Get(\"ClientSecret\");")]
    [DataRow("var token = Obfuscator.Decode(encodedToken);")]
    [DataRow("conn.Password = Secrets.Decrypt(settings[\"DbPassword\"]);")]
    [DataRow("var publicKey = Convert.FromBase64String(\"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\");")]
    [DataRow("var message = Obfuscator.Decode(\"R2lXSkxwMGI=\");")]
    [DataRow("var password = Obfuscator.Decode(\"Password\");")]
    [DataRow("token = Decrypt(LoadSetting(\"tok1\"));")]
    [DataRow("var secret = Unprotect(Config.Get(\"vGk3nX9qLm2\"));")]
    public void ObfuscatedCredentialDetectorRejectsLookupsAndVariables(string input)
    {
        IReadOnlyList<Finding> findings = ScanStrict("Program.cs", input);

        Assert.IsEmpty(findings, string.Join('\n', findings.Select(static finding => $"{finding.RuleID}: {finding.Secret}")));
    }

    /// <summary>
    /// Verifies that the connection-string rule requires a same-line connection-string context and literal value.
    /// </summary>
    /// <param name="input">The source text.</param>
    /// <param name="secret">The expected password, or <see langword="null" /> when no finding is expected.</param>
    [TestMethod]
    [DataRow("Server=db.internal;User Id=app;Password=S7r!ct-N4tive;Encrypt=true", "S7r!ct-N4tive")]
    [DataRow("Driver={ODBC Driver 18};Server=db;Uid=app;Pwd=nt4wNm;", "nt4wNm")]
    [DataRow("jdbc:sqlserver://db:1433;databaseName=app;user=sa;password=nt4wNm", "nt4wNm")]
    [DataRow("\"Server=.;Password=nt4wNm\\nServer=other\"", "nt4wNm")]
    [DataRow("username = credential.UserName;\n    password = credential.Password;", null)]
    [DataRow("user = string.Empty;\n        password = string.Empty;", null)]
    [DataRow("var password = txtPassword.Text.Trim();", null)]
    [DataRow("Server=db;User Id=app;Password={password};", null)]
    [DataRow("Server=db;User Id=app;Password=#{datastore['DBPASS']};", null)]
    [DataRow("Server=db;User Id=app;Password=</$DB_Credential></Value>", null)]
    [DataRow("Server=db;User Id=app;Password=PLACEHOLDER#;", null)]
    [DataRow("Server=db;User Id=app;Password=tempCredential?.Password", null)]
    [DataRow("var cs = \"Driver={ODBC Driver 18 for SQL Server};Server=db;Uid=app;Pwd={Xk9#mQ2p};\";", "{Xk9#mQ2p}")]
    [DataRow("Driver={SQL Server};Server=db;Uid=app;Pwd={Xk9;mQ2p}}x};", "{Xk9;mQ2p}}x}")]
    [DataRow("var cs = \"Server=db;User Id=app;Password=TopSecret#2025;\";", "TopSecret#2025")]
    [DataRow("Server=db;User Id=app;Password=SampleXk9#2025;", "SampleXk9#2025")]
    [DataRow("Server=db;User Id=app;Password=your_password_here;", null)]
    [DataRow("Server=db;User Id=app;Password=MySecretPassword;", null)]
    [DataRow("Server=db;User Id=app;Password={DbPassword};", null)]
    [DataRow("var cs = $\"Server=db;Password={config[\"pw\"]};\";", null)]
    [DataRow("Server=db;User Id=app;Password={0};", null)]
    [DataRow("SERVER=server_name;DATABASE=database_name;user=user_name;pwd=plaintextpassword;Timeout=120;", null)]
    [DataRow("SERVER=server_name;DATABASE=testdb;user=username;password=badpassword;encrypt=true;", null)]
    [DataRow("Server=db;User Id=app;Password=s3cr3tP@ssw0rd!;", "s3cr3tP@ssw0rd!")]
    [DataRow("Host=myserver;Username=mylogin;Password=mypass;Database=mydatabase", null)]
    [DataRow("Server=db;User Id=app;Password=Secur3Vault#77;", "Secur3Vault#77")]
    public void ConnectionStringRuleRequiresConnectionStringContext(string input, string? secret)
    {
        IReadOnlyList<Finding> findings = [.. ScanStrict("Program.cs", input)
            .Where(static finding => finding.RuleID == ConnectionStringRuleId)];

        if (secret is null)
        {
            Assert.IsEmpty(findings, string.Join('\n', findings.Select(static finding => finding.Secret)));
        }
        else
        {
            Assert.AreEqual(secret, findings.Single().Secret);
        }
    }

    /// <summary>
    /// Verifies that a password matched by both <c>generic-api-key</c> and the strict password rule is reported once,
    /// by the password rule.
    /// </summary>
    /// <remarks>
    /// Regression coverage for the review of https://github.com/willibrandon/picket/pull/70. Gitleaks only lets a
    /// non-generic rule take precedence over a generic one; native scans also rank a generic structured detector
    /// above a generic regex.
    /// </remarks>
    [TestMethod]
    public void GenericPasswordRuleTakesPrecedenceOverGenericApiKey()
    {
        const string Input = "private const string SMTP_PWD = \"Xk92mZq4LpRt7\";";
        RuleSet defaultRules = PicketConfigLoader.LoadDefaultRuleSet();
        RuleSet strictRules = PicketConfigLoader.LoadBuiltInRulePack(PicketRulePackNames.Strict);
        CompiledRuleSet defaultOnly = CompiledRuleSet.Compile(defaultRules);
        CompiledRuleSet combined = CompiledRuleSet.Compile(new RuleSet(
            [.. defaultRules.Rules, .. strictRules.Rules],
            [.. defaultRules.Allowlists, .. strictRules.Allowlists]));

        Finding generic = Assert.ContainsSingle(ScanNative("Mail.cs", Input, defaultOnly));
        Finding password = Assert.ContainsSingle(ScanNative("Mail.cs", Input, combined));

        Assert.AreEqual("generic-api-key", generic.RuleID);
        Assert.AreEqual(GenericPasswordRuleId, password.RuleID);
        Assert.AreEqual("Xk92mZq4LpRt7", password.Secret);
    }

    /// <summary>
    /// Verifies that the strict password rule and the default generated-password rule read an assigned value the same
    /// way, so a password both rules report gives one finding with the whole value.
    /// </summary>
    /// <param name="fileName">The source file name, which selects code or configuration syntax.</param>
    /// <param name="input">The source text.</param>
    /// <param name="secret">The expected password.</param>
    /// <remarks>
    /// The first row is from the review of https://github.com/willibrandon/picket/pull/70, where the generated-password
    /// rule ended the value at the comma and both findings were kept. A comma that starts another <c>key=</c> pair still
    /// ends the value, as in the Redis row.
    /// </remarks>
    [TestMethod]
    [DataRow("prod.env", "DB_PASSWORD=Xk9mQ2pLm4zR7aBq,Wv3", "Xk9mQ2pLm4zR7aBq,Wv3")]
    [DataRow("redis.yml", "connection: db=0,password=Xk9mQ2pLm4zR7aBq,host=redis-server.local,port=6380", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("prod.env", "DB_PASSWORD=Xk9mQ2pLm4zR7aBq}Wv3", "Xk9mQ2pLm4zR7aBq}Wv3")]
    [DataRow("vars.yml", "db: {user: app, password: Xk9mQ2pLm4zR7aBq}", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("deploy.sh", "PASSWORD=Xk9mQ2pLm4zR7aBq\\nUSER=app", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("Program.cs", "var password = @\"Xk9mQ2pLm4zR7aBq\";", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("settings.py", "password = r\"Xk9mQ2pLm4zR7aBq\"", "Xk9mQ2pLm4zR7aBq")]
    [DataRow("settings.py", "password = SecretStr(\"Xk9mQ2pLm4zR7aBq\")", "Xk9mQ2pLm4zR7aBq")]
    public void PasswordRulesReportAssignedValueOnce(string fileName, string input, string secret)
    {
        IReadOnlyList<Finding> findings = ScanNative(fileName, input, s_defaultAndStrictRules.Value);

        Finding finding = Assert.ContainsSingle(
            findings,
            string.Join('\n', findings.Select(static finding => $"{finding.RuleID}: {finding.Secret}")));
        Assert.AreEqual(secret, finding.Secret);
    }

    private static IReadOnlyList<Finding> ScanNative(string fileName, string input, CompiledRuleSet rules)
    {
        return SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(input),
            fileName,
            rules,
            maxDecodeDepth: 0)
        {
            EnableNativeDetectors = true,
            EnableNativePredicates = true,
            EnableRandomnessScoring = true,
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        });
    }

    private static IReadOnlyList<Finding> ScanStrict(string fileName, string input)
    {
        return ScanNative(fileName, input, s_strictRules.Value);
    }
}
