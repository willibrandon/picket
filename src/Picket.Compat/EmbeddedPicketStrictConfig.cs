namespace Picket.Compat;

internal static class EmbeddedPicketStrictConfig
{
    internal const string SourceVersion = "picket-strict-2026-12-10";

    internal static string Toml { get; } = CreateToml();

    private static string CreateToml()
    {
        string connectionStringPassword = CreateExample("S7r!ct-", "N4tive-42");
        string xmlConnectionStringPassword = CreateExample("nt4", "wNm");
        string shortPassword = CreateExample("63av", "7EX");
        string servicePassword = CreateExample("ubmc*JWRB", "#rYaN#yRH");
        string appSettingPassword = CreateExample("GiWJ", "Lp0b");
        string obfuscatedPassword = CreateExample("GyHQrN", "+5P2");
        string obfuscatedClientSecret = CreateExample("#mq#SccDvMs?tEE$p27xE", "&K#2dU=aoRBL4ud9Plk");
        string basicAuthorization = CreateExample("cGlja2V0LXVzZXI6", "UzdyIWN0LU5hdGl2ZS00Mg==");
        string basicAuthorizationPlaceholder = CreateExample("dXNlcm5hbWU6", "cGFzc3dvcmQ=");
        string sasSignature = CreateExample("Q2hhbmdlTWVOb3RSZWFs", "U2lnbmF0dXJlMTIzNDU2Nzg5MA%3D%3D");

        return $$"""
title = "picket strict rule pack"

[[rules]]
id = "picket-strict-connection-string-password"
description = "Detected a password embedded in a semicolon-delimited connection string."
regex = '''(?i)\b(?:server|data[ \t]+source|datasource|host|hostname|address|addr|network[ \t]+address|user[ \t]*id|userid|uid|user|username|database|databasename|initial[ \t]+catalog|port|provider|dsn|driver)[ \t]*=[^;\r\n]{0,256};(?:[ \t]*[a-z][a-z0-9 _.-]{0,40}=[^;\r\n]{0,256};){0,16}[ \t]*(?:password|pwd)[ \t]*=[ \t]*((?:[^\\;\r\n"'\x60]|\\[^nr;\r\n"'\x60]){5,256})'''
secretGroup = 1
entropy = 2
keywords = ["password", "pwd"]
tags = ["picket", "strict", "connection-string", "password"]
severity = "critical"
confidence = "medium"
rulePack = "picket-strict"
provider = "Database"
documentationUrl = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
examples = [
    "Server=db.internal;User Id=app;Password={{connectionStringPassword}};Encrypt=true",
    '''<add name="Default" connectionString="Data Source=db.internal;User ID=appuser;Password={{xmlConnectionStringPassword}};" />''',
]
negativeExamples = [
    "Server=db.internal;Integrated Security=true;Encrypt=true",
    "Server=db.internal;User Id=app;Password=${DATABASE_PASSWORD};Encrypt=true",
    "Server=db.internal;User Id=app;Password=ChangeMe123!;Encrypt=true",
    "Server=db.internal;User Id=app;Password={0};Encrypt=true",
    '''var connectionString = "Server=" + host + ";User Id=" + user + ";Password=" + password + ";";''',
    "builder.Password = options.Password;",
    "var password = txtPassword.Text.Trim();",
]

[[rules.allowlists]]
regexTarget = "secret"
regexes = [
    '''(?i)^(?:change(?:it|me)|dummy|example|p[a@4][s$5]{2}w(?:[o0]r)?d|placeholder|test|secret|redacted|masked)[^a-z]*$''',
    '''(?i)(?:password|passwd|secret|example|sample|dummy|placeholder|changeme|redacted|your[a-z0-9_-]*|[a-z0-9_-]*here\s*$)''',
    '''^(?:<|\{|\$\{|\$\(|%[^%]*%|[@:$][A-Za-z_][A-Za-z0-9_]*\s*$|\*+\s*$|[xX]{4,}\s*$|\.+\s*$|#+\s*$)''',
    '''(?:\$\{|#\{|\{\{|\{[0-9]+\})''',
    '''^[A-Za-z_][A-Za-z0-9_]*(?:\??\.[A-Za-z_][A-Za-z0-9_]*)+(?:\(.*)?\s*$''',
]

[[rules]]
id = "picket-strict-generic-password"
description = "Detected a password literal assigned in code or configuration."
regex = '''(?i)(?:pass|pw)'''
entropy = 1.5
keywords = ["pass", "pw"]
tags = ["picket", "strict", "password", "assignment"]
severity = "high"
confidence = "medium"
rulePack = "picket-strict"
provider = "Password"
documentationUrl = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
detector = "password-literal"
examples = [
    '''var password = "{{shortPassword}}";''',
    '''private const string SERVICE_PWD = "{{servicePassword}}";''',
    '''<add key="SmtpPassword" value="{{appSettingPassword}}" />''',
]
negativeExamples = [
    "var password = txtPassword.Text.Trim();",
    "builder.Password = options.Password;",
    '''password = "${DATABASE_PASSWORD}"''',
    '''password = "changeme"''',
    '''"password": "Passwort"''',
    '''if (password == "{{shortPassword}}")''',
]

[[rules]]
id = "picket-strict-obfuscated-credential"
description = "Detected a credential literal passed through a decode, decrypt, or deobfuscation helper."
regex = '''(?i)(?:decode|decrypt|obfuscat|unprotect|scramble|frombase64|atob|unhex)'''
keywords = ["decode", "decrypt", "obfuscat", "unprotect", "scramble", "frombase64", "atob", "unhex"]
tags = ["picket", "strict", "obfuscated", "assignment"]
severity = "high"
confidence = "medium"
rulePack = "picket-strict"
provider = "Credential"
documentationUrl = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
detector = "obfuscated-credential"
examples = [
    '''client.Password = Obfuscator.Decode("{{obfuscatedPassword}}");''',
    '''private static readonly string ClientSecret = Obfuscator.Decode("{{obfuscatedClientSecret}}");''',
]
negativeExamples = [
    '''var password = Environment.GetEnvironmentVariable("DB_PASSWORD");''',
    '''var clientSecret = Decoder.Instance.Get("ClientSecret");''',
    "var token = Obfuscator.Decode(encodedToken);",
]

[[rules]]
id = "picket-strict-basic-authorization"
description = "Detected an HTTP Basic authorization credential."
regex = '''(?i)\b(?:authorization|proxy-authorization)\s*[:=]\s*["']?basic\s+([A-Za-z0-9+/]{16,}={0,2})'''
secretGroup = 1
entropy = 3
keywords = ["authorization", "basic"]
tags = ["picket", "strict", "http", "basic-auth"]
severity = "critical"
confidence = "medium"
rulePack = "picket-strict"
provider = "HTTP"
documentationUrl = "https://www.rfc-editor.org/rfc/rfc7617"
examples = ["Authorization: Basic {{basicAuthorization}}"]
negativeExamples = [
    "Authorization: Bearer opaque-token-value",
    "Authorization: Basic {{basicAuthorizationPlaceholder}}",
]

[[rules.allowlists]]
regexTarget = "secret"
regexes = ['''^{{basicAuthorizationPlaceholder}}$''']

[[rules]]
id = "picket-strict-azure-sas-signature"
description = "Detected a signature in an Azure shared access signature query string."
regex = '''(?i)(?:[?&](?:sv|se|sp|sr)=[^&\s'"\x60]{1,256}){2,8}&sig=([A-Za-z0-9%+/]{20,}(?:%3D|=){0,2})'''
secretGroup = 1
entropy = 3
keywords = ["sig=", "sv="]
tags = ["picket", "strict", "azure", "sas", "signature"]
severity = "critical"
confidence = "medium"
rulePack = "picket-strict"
provider = "Azure"
documentationUrl = "https://learn.microsoft.com/azure/storage/common/storage-sas-overview"
examples = ["https://storage.example.invalid/container/blob?sv=2025-01-05&sp=r&se=2030-01-01T00%3A00%3A00Z&sr=b&sig={{sasSignature}}"]
negativeExamples = ["https://example.invalid/download?sig={{sasSignature}}"]
""";
    }

    private static string CreateExample(params string[] parts)
    {
        return string.Concat(parts);
    }
}
