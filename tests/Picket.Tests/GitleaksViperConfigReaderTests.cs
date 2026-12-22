using Picket.Compat;
using System.Security.Cryptography;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GitleaksViperConfigReader" />, with expectations captured from Gitleaks 8.30.1's viper 1.19
/// <c>ReadConfig</c>, <c>AllSettings</c>, and <c>Unmarshal</c> into <c>config.ViperConfig</c>.
/// </summary>
/// <remarks>
/// Each expectation is either <c>Parse: </c> or <c>Panic: </c> with the Go error or panic text, or the
/// <c>AllSettings</c> tree in <see cref="GoTomlTestDump" /> format followed by mapstructure's <c>Decode: </c> error text
/// or the decoded fields that are not zero.
/// </remarks>
[TestClass]
public sealed class GitleaksViperConfigReaderTests
{
    private const string EmbeddedGitleaksConfigDumpSha256 = "f6ea2197655ed3f08d21d67f161cfa64ae6ce8276ec06ee22da36fcbf5acb584";

    /// <summary>
    /// Verifies that a config reads, reshapes, and decodes as it does in Gitleaks, or fails with the same error text.
    /// </summary>
    /// <param name="toml">The config.</param>
    /// <param name="expected">The Go-captured result.</param>
    [TestMethod]
    [DataRow("[[rules]]\nid = \"a\"\n[[RULES]]\nid = \"b\"\n[[rules]]\nid = \"c\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"b\"}]}\nRules=1\nRules[0].ID=\"b\"", DisplayName = "case-collide-array-tables")]
    [DataRow("[[rules]]\nid = \"lower\"\nID = \"upper\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"upper\"}]}\nRules=1\nRules[0].ID=\"upper\"", DisplayName = "case-collide-lower-first")]
    [DataRow("Title = \"upper\"\ntitle = \"lower\"\n[Extend]\npath = \"a\"\n[extend]\nurl = \"b\"\n", "settings: {\"config\"=s\"\",\"extend\"={\"path\"=s\"a\"},\"title\"=s\"upper\"}\nTitle=\"upper\"\nExtend.Path=\"a\"", DisplayName = "case-collide-tables")]
    [DataRow("[[rules]]\nID = \"upper\"\nid = \"lower\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"upper\"}]}\nRules=1\nRules[0].ID=\"upper\"", DisplayName = "case-collide-upper-first")]
    [DataRow("config = [1, 2]\n", "settings: {\"config\"=[i1,i2]}\n", DisplayName = "case-config-array")]
    [DataRow("\"config.x\" = 1\n", "settings: {\"config\"=s\"\"}\n", DisplayName = "case-config-dotted")]
    [DataRow("config = \"doc.toml\"\ntitle = \"t\"\n", "settings: {\"config\"=s\"doc.toml\",\"title\"=s\"t\"}\nTitle=\"t\"", DisplayName = "case-config-key")]
    [DataRow("[config]\na = 1\n[config.b]\nc = 2\n", "settings: {\"config\"={\"a\"=i1,\"b\"={\"c\"=i2}}}\n", DisplayName = "case-config-table")]
    [DataRow("CONFIG = 5\n", "settings: {\"config\"=i5}\n", DisplayName = "case-config-upper")]
    [DataRow("[[rules]]\nID = \"a\"\nREGEX = \"b\"\nKeyWords = [\"x\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=[s\"x\"],\"regex\"=s\"b\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Regex=\"b\"\nRules[0].Keywords=[\"x\"]", DisplayName = "case-id-upper")]
    [DataRow("X = [[{A = 1}], {B = {C = 2}}]\n", "settings: {\"config\"=s\"\",\"x\"=[[{\"a\"=i1}],{\"b\"={\"c\"=i2}}]}\n", DisplayName = "case-nested-arrays-lowered")]
    [DataRow("[[rules]]\nid = \"x\"\n\"\u212Aeywords\" = [\"kelvin\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"x\",\"keywords\"=[s\"kelvin\"]}]}\nRules=1\nRules[0].ID=\"x\"\nRules[0].Keywords=[\"kelvin\"]", DisplayName = "case-unicode-kelvin")]
    [DataRow("[[rules]]\n\"\u0130D\" = \"dotted-I\"\nid = \"x\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"dotted-I\"}]}\nRules=1\nRules[0].ID=\"dotted-I\"", DisplayName = "case-unicode-key")]
    [DataRow("[[rules]]\nid = \"x\"\n\"tag\u017F\" = [\"long-s\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"x\",\"tag\u017F\"=[s\"long-s\"]}]}\nRules=1\nRules[0].ID=\"x\"\nRules[0].Tags=[\"long-s\"]", DisplayName = "case-unicode-long-s")]
    [DataRow("[[rules]]\nid = \"x\"\n\"\u1E9E\" = 1\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"x\",\"\u00DF\"=i1}]}\nRules=1\nRules[0].ID=\"x\"", DisplayName = "case-unicode-sharp-s")]
    [DataRow("\"extend.path\" = \"p\"\n\"extend.useDefault\" = true\n", "settings: {\"config\"=s\"\",\"extend\"={\"path\"=s\"p\",\"usedefault\"=btrue}}\nExtend.Path=\"p\"\nExtend.UseDefault=true", DisplayName = "dot-literal-extend")]
    [DataRow("\"x.a\" = [1, 2]\n[x.a]\n\"0\" = 3\n", "settings: {\"config\"=s\"\",\"x\"={\"a\"=[i1,i2]}}\n", DisplayName = "dot-literal-index-deep")]
    [DataRow("\"a.b\" = 1\n", "settings: {\"a\"={\"b\"=i1},\"config\"=s\"\"}\n", DisplayName = "dot-literal-key")]
    [DataRow("rules = [{}, {}]\n", "settings: {\"config\"=s\"\",\"rules\"=[{},{}]}\nRules=2", DisplayName = "empty-array-of-empty")]
    [DataRow("[[rules]]\n[[rules]]\nid = \"b\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{},{\"id\"=s\"b\"}]}\nRules=2\nRules[1].ID=\"b\"", DisplayName = "empty-rules-element")]
    [DataRow("[a]\n[b.c]\n[[d]]\n[e]\nf = {}\n", "settings: {\"config\"=s\"\",\"d\"=[{}]}\n", DisplayName = "empty-tables")]
    [DataRow("[[rules]]\nid = \"a\"\nallowlist.paths = [\"p\"]\nallowlist.regexes = [\"r\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlist\"={\"paths\"=[s\"p\"],\"regexes\"=[s\"r\"]},\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].AllowList={Description=\"\",Condition=\"\",Commits=nil,Paths=[\"p\"],RegexTarget=\"\",Regexes=[\"r\"],StopWords=nil}", DisplayName = "gl-dotted-rule-keys")]
    [DataRow("[allowlist]\npaths = [\"a\"]\n[[allowlists]]\npaths = [\"b\"]\n", "settings: {\"allowlist\"={\"paths\"=[s\"a\"]},\"allowlists\"=[{\"paths\"=[s\"b\"]}],\"config\"=s\"\"}\nAllowList=TargetRules:nil,{Description=\"\",Condition=\"\",Commits=nil,Paths=[\"a\"],RegexTarget=\"\",Regexes=nil,StopWords=nil}\nAllowlists=1\nAllowlists[0]=TargetRules:nil,{Description=\"\",Condition=\"\",Commits=nil,Paths=[\"b\"],RegexTarget=\"\",Regexes=nil,StopWords=nil}", DisplayName = "gl-double-allowlist")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = 3.5e0\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=f3.5,\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=3.5", DisplayName = "gl-entropy-exp")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = -1.0\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=f-1,\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=-1", DisplayName = "gl-entropy-neg")]
    [DataRow("extend.path = \"x\"\nextend.useDefault = false\n", "settings: {\"config\"=s\"\",\"extend\"={\"path\"=s\"x\",\"usedefault\"=bfalse}}\nExtend.Path=\"x\"", DisplayName = "gl-extend-dotted")]
    [DataRow("title = \"custom\"\ndescription = \"desc\"\nminVersion = \"v8.25.0\"\n[extend]\nuseDefault = true\ndisabledRules = [\"generic-api-key\", \"aws-access-token\"]\npath = \"base.toml\"\nurl = \"https://example.com/c.toml\"\n[[rules]]\nid = \"r1\"\ndescription = \"d\"\nregex = '''(?i)token[=:]\\s*([a-z0-9]{32})'''\npath = '''\\.env$'''\nsecretGroup = 1\nentropy = 3.5\nkeywords = [\"token\"]\ntags = [\"t1\", \"t2\"]\nskipReport = true\n[rules.allowlist]\ndescription = \"old\"\ncondition = \"AND\"\ncommits = [\"abc\"]\npaths = ['''test''']\nregexTarget = \"line\"\nregexes = ['''example''']\nstopwords = [\"fake\"]\n[[rules.allowlists]]\nregexes = [\"x\"]\n[[rules.allowlists]]\npaths = [\"y\"]\n[[rules.required]]\nid = \"r2\"\nwithinLines = 2\n[[rules.required]]\nid = \"r3\"\nwithinColumns = 40\n[[rules]]\nid = \"r2\"\nregex = \"b\"\n[allowlist]\ndescription = \"global\"\npaths = [\"vendor\"]\n[[allowlists]]\ntargetRules = [\"r1\"]\nregexes = [\"zzz\"]\n[[allowlists]]\ncondition = \"OR\"\nstopwords = [\"a\"]\n", "settings: {\"allowlist\"={\"description\"=s\"global\",\"paths\"=[s\"vendor\"]},\"allowlists\"=[{\"regexes\"=[s\"zzz\"],\"targetrules\"=[s\"r1\"]},{\"condition\"=s\"OR\",\"stopwords\"=[s\"a\"]}],\"config\"=s\"\",\"description\"=s\"desc\",\"extend\"={\"disabledrules\"=[s\"generic-api-key\",s\"aws-access-token\"],\"path\"=s\"base.toml\",\"url\"=s\"https://example.com/c.toml\",\"usedefault\"=btrue},\"minversion\"=s\"v8.25.0\",\"rules\"=[{\"allowlist\"={\"commits\"=[s\"abc\"],\"condition\"=s\"AND\",\"description\"=s\"old\",\"paths\"=[s\"test\"],\"regexes\"=[s\"example\"],\"regextarget\"=s\"line\",\"stopwords\"=[s\"fake\"]},\"allowlists\"=[{\"regexes\"=[s\"x\"]},{\"paths\"=[s\"y\"]}],\"description\"=s\"d\",\"entropy\"=f3.5,\"id\"=s\"r1\",\"keywords\"=[s\"token\"],\"path\"=s\"\\\\.env$\",\"regex\"=s\"(?i)token[=:]\\\\s*([a-z0-9]{32})\",\"required\"=[{\"id\"=s\"r2\",\"withinlines\"=i2},{\"id\"=s\"r3\",\"withincolumns\"=i40}],\"secretgroup\"=i1,\"skipreport\"=btrue,\"tags\"=[s\"t1\",s\"t2\"]},{\"id\"=s\"r2\",\"regex\"=s\"b\"}],\"title\"=s\"custom\"}\nTitle=\"custom\"\nDescription=\"desc\"\nExtend.Path=\"base.toml\"\nExtend.URL=\"https://example.com/c.toml\"\nExtend.UseDefault=true\nExtend.DisabledRules=[\"generic-api-key\",\"aws-access-token\"]\nRules=2\nRules[0].ID=\"r1\"\nRules[0].Description=\"d\"\nRules[0].Path=\"\\\\.env$\"\nRules[0].Regex=\"(?i)token[=:]\\\\s*([a-z0-9]{32})\"\nRules[0].SecretGroup=1\nRules[0].Entropy=3.5\nRules[0].Keywords=[\"token\"]\nRules[0].Tags=[\"t1\",\"t2\"]\nRules[0].AllowList={Description=\"old\",Condition=\"AND\",Commits=[\"abc\"],Paths=[\"test\"],RegexTarget=\"line\",Regexes=[\"example\"],StopWords=[\"fake\"]}\nRules[0].Allowlists=2\nRules[0].Allowlists[0]={Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=[\"x\"],StopWords=nil}\nRules[0].Allowlists[1]={Description=\"\",Condition=\"\",Commits=nil,Paths=[\"y\"],RegexTarget=\"\",Regexes=nil,StopWords=nil}\nRules[0].Required=2\nRules[0].Required[0]={ID=\"r2\",WithinLines=2,WithinColumns=nil}\nRules[0].Required[1]={ID=\"r3\",WithinLines=nil,WithinColumns=40}\nRules[0].SkipReport=true\nRules[1].ID=\"r2\"\nRules[1].Regex=\"b\"\nAllowList=TargetRules:nil,{Description=\"global\",Condition=\"\",Commits=nil,Paths=[\"vendor\"],RegexTarget=\"\",Regexes=nil,StopWords=nil}\nAllowlists=2\nAllowlists[0]=TargetRules:[\"r1\"],{Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=[\"zzz\"],StopWords=nil}\nAllowlists[1]=TargetRules:nil,{Description=\"\",Condition=\"OR\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=nil,StopWords=[\"a\"]}\nMinVersion=\"v8.25.0\"", DisplayName = "gl-full")]
    [DataRow("[[rules]]\nid = \"a\"\nregex = \"\"\"\nabc\\\n   def\"\"\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"regex\"=s\"abcdef\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Regex=\"abcdef\"", DisplayName = "gl-multiline-regex")]
    [DataRow("[[rules]]\nid = \"a\"\n[[rules.allowlists]]\nRegexTarget = \"match\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlists\"=[{\"regextarget\"=s\"match\"}],\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Allowlists=1\nRules[0].Allowlists[0]={Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"match\",Regexes=nil,StopWords=nil}", DisplayName = "gl-regexTarget-camel")]
    [DataRow("[[rules]]\nid = \"a\"\nallowlist = { paths = [\"p\"], stopwords = [\"s\"] }\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlist\"={\"paths\"=[s\"p\"],\"stopwords\"=[s\"s\"]},\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].AllowList={Description=\"\",Condition=\"\",Commits=nil,Paths=[\"p\"],RegexTarget=\"\",Regexes=nil,StopWords=[\"s\"]}", DisplayName = "gl-rules-inline-allowlist")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = 0\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=i0}]}\nRules=1\nRules[0].ID=\"a\"", DisplayName = "gl-secret-group-0")]
    [DataRow("[[rules]]\nid = \"a\"\n[rules.allowlist]\nstopWords = [\"x\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlist\"={\"stopwords\"=[s\"x\"]},\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].AllowList={Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=nil,StopWords=[\"x\"]}", DisplayName = "gl-stopWords-camel")]
    [DataRow("[[allowlists]]\ntargetrules = [\"a\"]\n", "settings: {\"allowlists\"=[{\"targetrules\"=[s\"a\"]}],\"config\"=s\"\"}\nAllowlists=1\nAllowlists[0]=TargetRules:[\"a\"],{Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=nil,StopWords=nil}", DisplayName = "gl-targetrules-lower")]
    [DataRow("foo = 1\n[[rules]]\nid = \"a\"\nbar = \"x\"\nprefilter = [\"y\"]\n[rules.verify]\nurl = \"x\"\n[allowlist]\nextra = true\n", "settings: {\"allowlist\"={\"extra\"=btrue},\"config\"=s\"\",\"foo\"=i1,\"rules\"=[{\"bar\"=s\"x\",\"id\"=s\"a\",\"prefilter\"=[s\"y\"],\"verify\"={\"url\"=s\"x\"}}]}\nRules=1\nRules[0].ID=\"a\"\nAllowList=TargetRules:nil,{Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=nil,StopWords=nil}", DisplayName = "gl-unknown-keys")]
    [DataRow("\"x.a\" = [1,2]\n[x]\n\"a.-1\" = 3\n", "Panic: runtime error: index out of range [-1]", DisplayName = "panic-det")]
    [DataRow("\"x.a\" = [[1,2]]\n[x]\n\"a.0.-3\" = 1\n", "Panic: runtime error: index out of range [-3]", DisplayName = "panic-det-nested")]
    [DataRow("[[rules]]\nid = \"a\"\n\"rules.0\" = [1]\n[rules]\n\"0.-1\" = 2\n", "Parse: While parsing config: toml: key rules should be a table, not a array table", DisplayName = "panic-det-rules")]
    [DataRow("allowlist = [{paths = [\"a\"]}]\n", "settings: {\"allowlist\"=[{\"paths\"=[s\"a\"]}],\"config\"=s\"\"}\nDecode: 1 error(s) decoding:\n\n* 'AllowList' expected a map, got 'slice'", DisplayName = "weak-allowlist-array")]
    [DataRow("allowlist = []\n", "settings: {\"allowlist\"=[],\"config\"=s\"\"}\nDecode: 1 error(s) decoding:\n\n* 'AllowList' expected a map, got 'slice'", DisplayName = "weak-allowlist-array-empty")]
    [DataRow("[allowlist]\ndescription = 1\ncondition = true\ncommits = \"a,b\"\npaths = 1\nregexTarget = 2.5\nregexes = \"\"\nstopwords = [1, \"x\"]\ntargetRules = \"r1,r2\"\n", "settings: {\"allowlist\"={\"commits\"=s\"a,b\",\"condition\"=btrue,\"description\"=i1,\"paths\"=i1,\"regexes\"=s\"\",\"regextarget\"=f2.5,\"stopwords\"=[i1,s\"x\"],\"targetrules\"=s\"r1,r2\"},\"config\"=s\"\"}\nAllowList=TargetRules:[\"r1\",\"r2\"],{Description=\"1\",Condition=\"1\",Commits=[\"a\",\"b\"],Paths=[\"1\"],RegexTarget=\"2.5\",Regexes=[],StopWords=[\"1\",\"x\"]}", DisplayName = "weak-allowlist-fields")]
    [DataRow("allowlist = \"x\"\n", "settings: {\"allowlist\"=s\"x\",\"config\"=s\"\"}\nDecode: 1 error(s) decoding:\n\n* 'AllowList' expected a map, got 'string'", DisplayName = "weak-allowlist-string")]
    [DataRow("allowlists = [2020-01-01]\n", "settings: {\"allowlists\"=[D2020-1-1],\"config\"=s\"\"}\nAllowlists=1\nAllowlists[0]=TargetRules:nil,{Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=nil,StopWords=nil}", DisplayName = "weak-allowlists-dates")]
    [DataRow("allowlists = [{paths = [\"a\"]}, 1, \"b\"]\n", "settings: {\"allowlists\"=[{\"paths\"=[s\"a\"]},i1,s\"b\"],\"config\"=s\"\"}\nDecode: 2 error(s) decoding:\n\n* 'Allowlists[1]' expected a map, got 'int64'\n* 'Allowlists[2]' expected a map, got 'string'", DisplayName = "weak-allowlists-mixed")]
    [DataRow("allowlists = \"abc\"\n", "settings: {\"allowlists\"=s\"abc\",\"config\"=s\"\"}\nDecode: 1 error(s) decoding:\n\n* 'Allowlists[0]' expected a map, got 'string'", DisplayName = "weak-allowlists-string")]
    [DataRow("[allowlists]\npaths = [\"a\"]\n", "settings: {\"allowlists\"={\"paths\"=[s\"a\"]},\"config\"=s\"\"}\nAllowlists=1\nAllowlists[0]=TargetRules:nil,{Description=\"\",Condition=\"\",Commits=nil,Paths=[\"a\"],RegexTarget=\"\",Regexes=nil,StopWords=nil}", DisplayName = "weak-allowlists-table")]
    [DataRow("description = 5\n", "settings: {\"config\"=s\"\",\"description\"=i5}\nDescription=\"5\"", DisplayName = "weak-description-5")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = [1.5]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=[f1.5],\"id\"=s\"a\"}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].Entropy' expected type 'float64', got unconvertible type '[]interface {}', value: '[1.5]'", DisplayName = "weak-entropy-array")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = true\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=btrue,\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=1", DisplayName = "weak-entropy-bool")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = \"\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"\",\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"", DisplayName = "weak-entropy-empty-string")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = 3\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=i3,\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=3", DisplayName = "weak-entropy-int")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = \"1.5\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"1.5\",\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=1.5", DisplayName = "weak-entropy-string")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = \"high\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"high\",\"id\"=s\"a\"}]}\nDecode: 1 error(s) decoding:\n\n* cannot parse 'Rules[0].Entropy' as float: strconv.ParseFloat: parsing \"high\": invalid syntax", DisplayName = "weak-entropy-string-bad")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = \"1e3\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"1e3\",\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=1000", DisplayName = "weak-entropy-string-exp")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = \"0x1p-2\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"0x1p-2\",\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=0.25", DisplayName = "weak-entropy-string-hex")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = \"Inf\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"Inf\",\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Entropy=+Inf", DisplayName = "weak-entropy-string-inf")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = \"1e999\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"1e999\",\"id\"=s\"a\"}]}\nDecode: 1 error(s) decoding:\n\n* cannot parse 'Rules[0].Entropy' as float: strconv.ParseFloat: parsing \"1e999\": value out of range", DisplayName = "weak-entropy-string-range")]
    [DataRow("[[rules]]\nid = \"a\"\nentropy = {}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"entropy\"={},\"id\"=s\"a\"}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].Entropy' expected type 'float64', got unconvertible type 'map[string]interface {}', value: 'map[]'", DisplayName = "weak-entropy-table")]
    [DataRow("[[rules]]\nid = {z = 1}\ndescription = {a = 1}\npath = [1]\nregex = []\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"description\"={\"a\"=i1},\"id\"={\"z\"=i1},\"path\"=[i1],\"regex\"=[]}]}\nDecode: 4 error(s) decoding:\n\n* 'Rules[0].Description' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[a:1]'\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[z:1]'\n* 'Rules[0].Path' expected type 'string', got unconvertible type '[]interface {}', value: '[1]'\n* 'Rules[0].Regex' expected type 'string', got unconvertible type '[]interface {}', value: '[]'", DisplayName = "weak-errors-multi-field")]
    [DataRow("[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n[[rules]]\nid = {}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}},{\"id\"={}}]}\nDecode: 11 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[10].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[1].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[2].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[3].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[4].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[5].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[6].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[7].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[8].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[9].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'", DisplayName = "weak-errors-sort")]
    [DataRow("extend = [1]\n", "settings: {\"config\"=s\"\",\"extend\"=[i1]}\nDecode: 1 error(s) decoding:\n\n* 'Extend' expected a map, got 'slice'", DisplayName = "weak-extend-array")]
    [DataRow("extend = 2020-01-01\n", "settings: {\"config\"=s\"\",\"extend\"=D2020-1-1}\n", DisplayName = "weak-extend-date")]
    [DataRow("[extend]\ndisabledRules = [\"a\", 2, {x = 1}]\n", "settings: {\"config\"=s\"\",\"extend\"={\"disabledrules\"=[s\"a\",i2,{\"x\"=i1}]}}\nDecode: 1 error(s) decoding:\n\n* 'Extend.DisabledRules[2]' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[x:1]'", DisplayName = "weak-extend-disabled-array")]
    [DataRow("[extend]\ndisabledRules = 3\n", "settings: {\"config\"=s\"\",\"extend\"={\"disabledrules\"=i3}}\nExtend.DisabledRules=[\"3\"]", DisplayName = "weak-extend-disabled-int")]
    [DataRow("[extend]\npath = 5\nurl = true\nuseDefault = \"1\"\ndisabledRules = \"a,b\"\n", "settings: {\"config\"=s\"\",\"extend\"={\"disabledrules\"=s\"a,b\",\"path\"=i5,\"url\"=btrue,\"usedefault\"=s\"1\"}}\nExtend.Path=\"5\"\nExtend.URL=\"1\"\nExtend.UseDefault=true\nExtend.DisabledRules=[\"a\",\"b\"]", DisplayName = "weak-extend-fields")]
    [DataRow("extend = \"x\"\n", "settings: {\"config\"=s\"\",\"extend\"=s\"x\"}\nDecode: 1 error(s) decoding:\n\n* 'Extend' expected a map, got 'string'", DisplayName = "weak-extend-string")]
    [DataRow("[extend]\nuseDefault = \"maybe\"\n", "settings: {\"config\"=s\"\",\"extend\"={\"usedefault\"=s\"maybe\"}}\nDecode: 1 error(s) decoding:\n\n* cannot parse 'Extend.UseDefault' as bool: strconv.ParseBool: parsing \"maybe\": invalid syntax", DisplayName = "weak-extend-usedefault-bad")]
    [DataRow("[[rules]]\nid = [1.0, 1e100, 1.5e-10, 123456789012345678.0, inf, -inf, nan, -0.0]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=[f1,f1e+100,f1.5e-10,f1.2345678901234568e+17,f+Inf,f-Inf,fNaN,f-0]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type '[]interface {}', value: '[1 1e+100 1.5e-10 1.2345678901234568e+17 +Inf -Inf NaN -0]'", DisplayName = "weak-format-floats")]
    [DataRow("[[rules]]\nid = {b = 1, a = 2, \"A\" = 3, \"\u00E9\" = 4, \"z\" = [1, {y = 2}]}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"={\"a\"=i3,\"b\"=i1,\"z\"=[i1,{\"y\"=i2}],\"\u00E9\"=i4}}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[a:3 b:1 z:[1 map[y:2]] \u00E9:4]'", DisplayName = "weak-format-map")]
    [DataRow("[[rules]]\nid = [\"a b\", \"\", \"\\n\", \"\u00E9\", \"\\u0000\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=[s\"a b\",s\"\",s\"\\n\",s\"\u00E9\",s\"\\x00\"]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type '[]interface {}', value: '[a b  \n \u00E9 \0]'", DisplayName = "weak-format-strings")]
    [DataRow("[[rules]]\nid = [07:32:00, 07:32:00.1, 07:32:00.120, 07:32:00.000001, 07:32:00.1234567891, 2020-02-29T23:59:60, 2020-12-31T23:59:60Z, 2020-01-01T00:00:00+00:00, 2020-01-01T00:00:00-00:00, 2020-01-01T00:00:00.000000001+05:45, 0001-01-01T00:00:00Z, 9999-12-31T23:59:59.999999999-23:59]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=[T7:32:0.0/0,T7:32:0.100000000/1,T7:32:0.120000000/3,T7:32:0.1000/6,T7:32:0.123456789/9,DT2020-2-29/23:59:60.0/0,Z\"2021-01-01 00:00:00 +0000 UTC\",Z\"2020-01-01 00:00:00 +0000 UTC\",Z\"2020-01-01 00:00:00 +0000 UTC\",Z\"2020-01-01 00:00:00.000000001 +0545 +0545\",Z\"0001-01-01 00:00:00 +0000 UTC\",Z\"9999-12-31 23:59:59.999999999 -2359 -2359\"]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type '[]interface {}', value: '[07:32:00 07:32:00.1 07:32:00.120 07:32:00.000001 07:32:00.123456789 2020-02-29T23:59:60 2021-01-01 00:00:00 +0000 UTC 2020-01-01 00:00:00 +0000 UTC 2020-01-01 00:00:00 +0000 UTC 2020-01-01 00:00:00.000000001 +0545 +0545 0001-01-01 00:00:00 +0000 UTC 9999-12-31 23:59:59.999999999 -2359 -2359]'", DisplayName = "weak-format-times")]
    [DataRow("[[rules]]\nid = [\"a\", 1]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=[s\"a\",i1]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type '[]interface {}', value: '[a 1]'", DisplayName = "weak-id-array")]
    [DataRow("[[rules]]\nid = false\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=bfalse}]}\nRules=1\nRules[0].ID=\"0\"", DisplayName = "weak-id-bool-false")]
    [DataRow("[[rules]]\nid = true\nregex = \"a\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=btrue,\"regex\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"1\"\nRules[0].Regex=\"a\"", DisplayName = "weak-id-bool-true")]
    [DataRow("[[rules]]\nid = 2020-01-02\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=D2020-1-2}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'toml.LocalDate', value: '2020-01-02'", DisplayName = "weak-id-date")]
    [DataRow("[[rules]]\nid = 1979-05-27T07:32:00\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=DT1979-5-27/7:32:0.0/0}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'toml.LocalDateTime', value: '1979-05-27T07:32:00'", DisplayName = "weak-id-datetime")]
    [DataRow("[[rules]]\nid = []\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=[]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type '[]interface {}', value: '[]'", DisplayName = "weak-id-empty-array")]
    [DataRow("[[rules]]\nid = 1.5\nregex = \"a\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=f1.5,\"regex\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"1.5\"\nRules[0].Regex=\"a\"", DisplayName = "weak-id-float")]
    [DataRow("[[rules]]\nid = 1e21\nregex = \"a\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=f1e+21,\"regex\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"1000000000000000000000\"\nRules[0].Regex=\"a\"", DisplayName = "weak-id-float-big")]
    [DataRow("[[rules]]\nid = 1e-7\nregex = \"a\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=f1e-07,\"regex\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"0.0000001\"\nRules[0].Regex=\"a\"", DisplayName = "weak-id-float-small")]
    [DataRow("[[rules]]\nid = inf\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=f+Inf}]}\nRules=1\nRules[0].ID=\"+Inf\"", DisplayName = "weak-id-inf")]
    [DataRow("[[rules]]\nid = 5\nregex = \"a\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=i5,\"regex\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"5\"\nRules[0].Regex=\"a\"", DisplayName = "weak-id-int")]
    [DataRow("[[rules]]\nid = nan\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=fNaN}]}\nRules=1\nRules[0].ID=\"NaN\"", DisplayName = "weak-id-nan")]
    [DataRow("[[rules]]\nid = -inf\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=f-Inf}]}\nRules=1\nRules[0].ID=\"-Inf\"", DisplayName = "weak-id-neg-inf")]
    [DataRow("[[rules]]\nid = {a = [1, 2.5, {c = true}], b = 1979-05-27}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"={\"a\"=[i1,f2.5,{\"c\"=btrue}],\"b\"=D1979-5-27}}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[a:[1 2.5 map[c:true]] b:1979-05-27]'", DisplayName = "weak-id-nested")]
    [DataRow("[[rules]]\nid = 1979-05-27T07:32:00-07:00\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=Z\"1979-05-27 07:32:00 -0700 -0700\"}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'time.Time', value: '1979-05-27 07:32:00 -0700 -0700'", DisplayName = "weak-id-offset")]
    [DataRow("[[rules]]\nid = 1979-05-27T07:32:00.5Z\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=Z\"1979-05-27 07:32:00.5 +0000 UTC\"}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'time.Time', value: '1979-05-27 07:32:00.5 +0000 UTC'", DisplayName = "weak-id-offset-z")]
    [DataRow("[[rules]]\nid = {a = 1, b = \"x\"}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"={\"a\"=i1,\"b\"=s\"x\"}}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[a:1 b:x]'", DisplayName = "weak-id-table")]
    [DataRow("[[rules]]\nid = 07:32:00.123\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=T7:32:0.123000000/3}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].ID' expected type 'string', got unconvertible type 'toml.LocalTime', value: '07:32:00.123'", DisplayName = "weak-id-time")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = false\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=bfalse}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[\"0\"]", DisplayName = "weak-keywords-bool")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = \",a,,b,\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=s\",a,,b,\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[\"\",\"a\",\"\",\"b\",\"\"]", DisplayName = "weak-keywords-commas")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = 2020-01-01\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=D2020-1-1}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].Keywords[0]' expected type 'string', got unconvertible type 'toml.LocalDate', value: '2020-01-01'", DisplayName = "weak-keywords-date")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = [2020-01-01, 10:00:00, 2020-01-01T10:00:00, 2020-01-01T10:00:00+01:30]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=[D2020-1-1,T10:0:0.0/0,DT2020-1-1/10:0:0.0/0,Z\"2020-01-01 10:00:00 +0130 +0130\"]}]}\nDecode: 4 error(s) decoding:\n\n* 'Rules[0].Keywords[0]' expected type 'string', got unconvertible type 'toml.LocalDate', value: '2020-01-01'\n* 'Rules[0].Keywords[1]' expected type 'string', got unconvertible type 'toml.LocalTime', value: '10:00:00'\n* 'Rules[0].Keywords[2]' expected type 'string', got unconvertible type 'toml.LocalDateTime', value: '2020-01-01T10:00:00'\n* 'Rules[0].Keywords[3]' expected type 'string', got unconvertible type 'time.Time', value: '2020-01-01 10:00:00 +0130 +0130'", DisplayName = "weak-keywords-date-array")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = []\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=[]}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[]", DisplayName = "weak-keywords-empty-array")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = {}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"={}}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[]", DisplayName = "weak-keywords-empty-inline")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = \"\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=s\"\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[]", DisplayName = "weak-keywords-empty-string")]
    [DataRow("[[rules]]\nid = \"a\"\n[rules.keywords]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"={}}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[]", DisplayName = "weak-keywords-empty-table")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = 2.50\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=f2.5}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[\"2.5\"]", DisplayName = "weak-keywords-float")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = 5\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=i5}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[\"5\"]", DisplayName = "weak-keywords-int")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = [\"a\", 1, true, 2.5, -0.0]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=[s\"a\",i1,btrue,f2.5,f-0]}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[\"a\",\"1\",\"1\",\"2.5\",\"-0\"]", DisplayName = "weak-keywords-mixed-array")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = [[\"a\"], \"b\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=[[s\"a\"],s\"b\"]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].Keywords[0]' expected type 'string', got unconvertible type '[]interface {}', value: '[a]'", DisplayName = "weak-keywords-nested-array")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = \"abc,tok\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=s\"abc,tok\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Keywords=[\"abc\",\"tok\"]", DisplayName = "weak-keywords-string")]
    [DataRow("[[rules]]\nid = \"a\"\nkeywords = {a = 1}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"={\"a\"=i1}}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].Keywords[0]' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[a:1]'", DisplayName = "weak-keywords-table")]
    [DataRow("minVersion = 2020-01-01\n", "settings: {\"config\"=s\"\",\"minversion\"=D2020-1-1}\nDecode: 1 error(s) decoding:\n\n* 'MinVersion' expected type 'string', got unconvertible type 'toml.LocalDate', value: '2020-01-01'", DisplayName = "weak-minversion-date")]
    [DataRow("minVersion = 8.21\n", "settings: {\"config\"=s\"\",\"minversion\"=f8.21}\nMinVersion=\"8.21\"", DisplayName = "weak-minversion-float")]
    [DataRow("[[rules]]\nid = \"a\"\n[[rules.required]]\nid = \"b\"\nwithinLines = \"x\"\nwithinColumns = [1]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=[{\"id\"=s\"b\",\"withincolumns\"=[i1],\"withinlines\"=s\"x\"}]}]}\nDecode: 2 error(s) decoding:\n\n* 'Rules[0].Required[0].withinColumns' expected type 'int', got unconvertible type '[]interface {}', value: '[1]'\n* cannot parse 'Rules[0].Required[0].withinLines' as int: strconv.ParseInt: parsing \"x\": invalid syntax", DisplayName = "weak-required-bad")]
    [DataRow("[[rules]]\nid = \"a\"\n[[rules.required]]\nid = \"b\"\nwithinLines = true\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=[{\"id\"=s\"b\",\"withinlines\"=btrue}]}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Required=1\nRules[0].Required[0]={ID=\"b\",WithinLines=1,WithinColumns=nil}", DisplayName = "weak-required-bool")]
    [DataRow("[[rules]]\nid = \"a\"\n[[rules.required]]\nID = \"b\"\nWITHINLINES = 1\nWithinColumns = -4\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=[{\"id\"=s\"b\",\"withincolumns\"=i-4,\"withinlines\"=i1}]}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Required=1\nRules[0].Required[0]={ID=\"b\",WithinLines=1,WithinColumns=-4}", DisplayName = "weak-required-case")]
    [DataRow("[[rules]]\nid = \"a\"\nrequired = [2020-01-01, {id = \"c\"}]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=[D2020-1-1,{\"id\"=s\"c\"}]}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Required=2\nRules[0].Required[0]={ID=\"\",WithinLines=nil,WithinColumns=nil}\nRules[0].Required[1]={ID=\"c\",WithinLines=nil,WithinColumns=nil}", DisplayName = "weak-required-date")]
    [DataRow("[[rules]]\nid = \"a\"\n[[rules.required]]\nid = 7\nwithinLines = \"3\"\nwithinColumns = 2.7\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=[{\"id\"=i7,\"withincolumns\"=f2.7,\"withinlines\"=s\"3\"}]}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Required=1\nRules[0].Required[0]={ID=\"7\",WithinLines=3,WithinColumns=2}", DisplayName = "weak-required-fields")]
    [DataRow("[[rules]]\nid = []\nsecretGroup = \"x\"\nentropy = \"y\"\nskipReport = \"z\"\nkeywords = [{}, []]\n[[rules.required]]\nwithinLines = \"q\"\n[[rules]]\nid = {}\n[allowlist]\npaths = [[1]]\n", "settings: {\"allowlist\"={\"paths\"=[[i1]]},\"config\"=s\"\",\"rules\"=[{\"entropy\"=s\"y\",\"id\"=[],\"keywords\"=[{},[]],\"required\"=[{\"withinlines\"=s\"q\"}],\"secretgroup\"=s\"x\",\"skipreport\"=s\"z\"},{\"id\"={}}]}\nDecode: 9 error(s) decoding:\n\n* 'AllowList.Paths[0]' expected type 'string', got unconvertible type '[]interface {}', value: '[1]'\n* 'Rules[0].ID' expected type 'string', got unconvertible type '[]interface {}', value: '[]'\n* 'Rules[0].Keywords[0]' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* 'Rules[0].Keywords[1]' expected type 'string', got unconvertible type '[]interface {}', value: '[]'\n* 'Rules[1].ID' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'\n* cannot parse 'Rules[0].Entropy' as float: strconv.ParseFloat: parsing \"y\": invalid syntax\n* cannot parse 'Rules[0].Required[0].withinLines' as int: strconv.ParseInt: parsing \"q\": invalid syntax\n* cannot parse 'Rules[0].SecretGroup' as int: strconv.ParseInt: parsing \"x\": invalid syntax\n* cannot parse 'Rules[0].SkipReport' as bool: strconv.ParseBool: parsing \"z\": invalid syntax", DisplayName = "weak-required-many-errors")]
    [DataRow("[[rules]]\nid = \"a\"\nrequired = \"x\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=s\"x\"}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].Required[0]' expected a map, got 'string'", DisplayName = "weak-required-string")]
    [DataRow("[[rules]]\nid = \"a\"\nrequired = [\"x\", \"y\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=[s\"x\",s\"y\"]}]}\nDecode: 2 error(s) decoding:\n\n* 'Rules[0].Required[0]' expected a map, got 'string'\n* 'Rules[0].Required[1]' expected a map, got 'string'", DisplayName = "weak-required-strings")]
    [DataRow("[[rules]]\nid = \"a\"\n[rules.required]\nid = \"b\"\nwithinLines = 3\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"={\"id\"=s\"b\",\"withinlines\"=i3}}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Required=1\nRules[0].Required[0]={ID=\"b\",WithinLines=3,WithinColumns=nil}", DisplayName = "weak-required-table")]
    [DataRow("[[rules]]\nid = \"a\"\n[[rules.required]]\nid = \"b\"\nwithinLines = 0\nwithinColumns = \"\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"required\"=[{\"id\"=s\"b\",\"withincolumns\"=s\"\",\"withinlines\"=i0}]}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Required=1\nRules[0].Required[0]={ID=\"b\",WithinLines=0,WithinColumns=0}", DisplayName = "weak-required-zero")]
    [DataRow("[[rules]]\nid = \"a\"\nallowlist = 2020-01-01\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlist\"=D2020-1-1,\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].AllowList={Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=nil,StopWords=nil}", DisplayName = "weak-rule-allowlist-date")]
    [DataRow("[[rules]]\nid = \"a\"\nallowlist = {regexes = \"x,y\", commits = 5}\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlist\"={\"commits\"=i5,\"regexes\"=s\"x,y\"},\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].AllowList={Description=\"\",Condition=\"\",Commits=[\"5\"],Paths=nil,RegexTarget=\"\",Regexes=[\"x\",\"y\"],StopWords=nil}", DisplayName = "weak-rule-allowlist-inline")]
    [DataRow("[[rules]]\nid = \"a\"\nallowlist = \"x\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlist\"=s\"x\",\"id\"=s\"a\"}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].AllowList' expected a map, got 'string'", DisplayName = "weak-rule-allowlist-string")]
    [DataRow("[[rules]]\nid = \"a\"\nallowlists = [{}]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlists\"=[{}],\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Allowlists=1\nRules[0].Allowlists[0]={Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=nil,StopWords=nil}", DisplayName = "weak-rule-allowlists-empty-inline")]
    [DataRow("[[rules]]\nid = \"a\"\nallowlists = \"x\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlists\"=s\"x\",\"id\"=s\"a\"}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].Allowlists[0]' expected a map, got 'string'", DisplayName = "weak-rule-allowlists-string")]
    [DataRow("[[rules]]\nid = \"a\"\n[rules.allowlists]\nregexes = [\"x\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"allowlists\"={\"regexes\"=[s\"x\"]},\"id\"=s\"a\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Allowlists=1\nRules[0].Allowlists[0]={Description=\"\",Condition=\"\",Commits=nil,Paths=nil,RegexTarget=\"\",Regexes=[\"x\"],StopWords=nil}", DisplayName = "weak-rule-allowlists-table")]
    [DataRow("rules = [2020-01-01, 10:00:00, 2020-01-01T10:00:00, 2020-01-01T10:00:00Z]\n", "settings: {\"config\"=s\"\",\"rules\"=[D2020-1-1,T10:0:0.0/0,DT2020-1-1/10:0:0.0/0,Z\"2020-01-01 10:00:00 +0000 UTC\"]}\nRules=4", DisplayName = "weak-rules-array-of-dates")]
    [DataRow("rules = [\"a\", \"b\"]\n", "settings: {\"config\"=s\"\",\"rules\"=[s\"a\",s\"b\"]}\nDecode: 2 error(s) decoding:\n\n* 'Rules[0]' expected a map, got 'string'\n* 'Rules[1]' expected a map, got 'string'", DisplayName = "weak-rules-array-of-strings")]
    [DataRow("rules = \"a,b\"\n", "settings: {\"config\"=s\"\",\"rules\"=s\"a,b\"}\nDecode: 2 error(s) decoding:\n\n* 'Rules[0]' expected a map, got 'string'\n* 'Rules[1]' expected a map, got 'string'", DisplayName = "weak-rules-comma-string")]
    [DataRow("rules = []\n", "settings: {\"config\"=s\"\",\"rules\"=[]}\n", DisplayName = "weak-rules-empty-array")]
    [DataRow("rules = \"\"\n", "settings: {\"config\"=s\"\",\"rules\"=s\"\"}\n", DisplayName = "weak-rules-empty-string")]
    [DataRow("rules = {}\n", "settings: {\"config\"=s\"\"}\n", DisplayName = "weak-rules-empty-table")]
    [DataRow("rules = [{id = \"a\", regex = \"b\", keywords = [\"k\"]}, {ID = \"B\"}]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"keywords\"=[s\"k\"],\"regex\"=s\"b\"},{\"id\"=s\"B\"}]}\nRules=2\nRules[0].ID=\"a\"\nRules[0].Regex=\"b\"\nRules[0].Keywords=[\"k\"]\nRules[1].ID=\"B\"", DisplayName = "weak-rules-inline-tables")]
    [DataRow("rules = 1\n", "settings: {\"config\"=s\"\",\"rules\"=i1}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0]' expected a map, got 'int64'", DisplayName = "weak-rules-int")]
    [DataRow("rules = [{id = \"a\"}, 1, \"s\", [], {}]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\"},i1,s\"s\",[],{}]}\nDecode: 3 error(s) decoding:\n\n* 'Rules[1]' expected a map, got 'int64'\n* 'Rules[2]' expected a map, got 'string'\n* 'Rules[3]' expected a map, got 'slice'", DisplayName = "weak-rules-mixed")]
    [DataRow("rules = \"abc\"\n", "settings: {\"config\"=s\"\",\"rules\"=s\"abc\"}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0]' expected a map, got 'string'", DisplayName = "weak-rules-string")]
    [DataRow("[rules]\nid = \"a\"\nregex = \"b\"\n", "settings: {\"config\"=s\"\",\"rules\"={\"id\"=s\"a\",\"regex\"=s\"b\"}}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Regex=\"b\"", DisplayName = "weak-rules-table")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = [1]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=[i1]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].SecretGroup' expected type 'int', got unconvertible type '[]interface {}', value: '[1]'", DisplayName = "weak-secretgroup-array")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = \"abc\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=s\"abc\"}]}\nDecode: 1 error(s) decoding:\n\n* cannot parse 'Rules[0].SecretGroup' as int: strconv.ParseInt: parsing \"abc\": invalid syntax", DisplayName = "weak-secretgroup-bad-string")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = 1e300\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=f1e+300}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=-9223372036854775808", DisplayName = "weak-secretgroup-big-float")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = true\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=btrue}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=1", DisplayName = "weak-secretgroup-bool")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = 2020-01-01\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=D2020-1-1}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].SecretGroup' expected type 'int', got unconvertible type 'toml.LocalDate', value: '2020-01-01'", DisplayName = "weak-secretgroup-date")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = \"\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=s\"\"}]}\nRules=1\nRules[0].ID=\"a\"", DisplayName = "weak-secretgroup-empty-string")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = 2.9\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=f2.9}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=2", DisplayName = "weak-secretgroup-float")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = \"0x1f\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=s\"0x1f\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=31", DisplayName = "weak-secretgroup-hex-string")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = -inf\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=f-Inf}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=-9223372036854775808", DisplayName = "weak-secretgroup-inf")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = 9223372036854775807\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=i9223372036854775807}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=9223372036854775807", DisplayName = "weak-secretgroup-max")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = nan\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=fNaN}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=-9223372036854775808", DisplayName = "weak-secretgroup-nan")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = -2.9\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=f-2.9}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=-2", DisplayName = "weak-secretgroup-neg-float")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = -1\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=i-1}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=-1", DisplayName = "weak-secretgroup-negative")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = \"0o17\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=s\"0o17\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=15", DisplayName = "weak-secretgroup-octal-string")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = \"99999999999999999999\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=s\"99999999999999999999\"}]}\nDecode: 1 error(s) decoding:\n\n* cannot parse 'Rules[0].SecretGroup' as int: strconv.ParseInt: parsing \"99999999999999999999\": value out of range", DisplayName = "weak-secretgroup-range-string")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = \"2\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=s\"2\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=2", DisplayName = "weak-secretgroup-string")]
    [DataRow("[[rules]]\nid = \"a\"\nsecretGroup = \"1_000\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"secretgroup\"=s\"1_000\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SecretGroup=1000", DisplayName = "weak-secretgroup-underscore-string")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = [true]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=[btrue]}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].SkipReport' expected type 'bool', got unconvertible type '[]interface {}', value: '[true]'", DisplayName = "weak-skipreport-array")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = 2020-01-01\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=D2020-1-1}]}\nDecode: 1 error(s) decoding:\n\n* 'Rules[0].SkipReport' expected type 'bool', got unconvertible type 'toml.LocalDate', value: '2020-01-01'", DisplayName = "weak-skipreport-date")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = 0.0\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=f0}]}\nRules=1\nRules[0].ID=\"a\"", DisplayName = "weak-skipreport-float")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = 2\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=i2}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SkipReport=true", DisplayName = "weak-skipreport-int")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = nan\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=fNaN}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SkipReport=true", DisplayName = "weak-skipreport-nan")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = \"true\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=s\"true\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SkipReport=true", DisplayName = "weak-skipreport-string")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = \"yes\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=s\"yes\"}]}\nDecode: 1 error(s) decoding:\n\n* cannot parse 'Rules[0].SkipReport' as bool: strconv.ParseBool: parsing \"yes\": invalid syntax", DisplayName = "weak-skipreport-string-bad")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = \"\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=s\"\"}]}\nRules=1\nRules[0].ID=\"a\"", DisplayName = "weak-skipreport-string-empty")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = \"T\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=s\"T\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].SkipReport=true", DisplayName = "weak-skipreport-string-t")]
    [DataRow("[[rules]]\nid = \"a\"\nskipReport = 0\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"skipreport\"=i0}]}\nRules=1\nRules[0].ID=\"a\"", DisplayName = "weak-skipreport-zero")]
    [DataRow("[[rules]]\nid = \"a\"\ntags = \"x\"\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"tags\"=s\"x\"}]}\nRules=1\nRules[0].ID=\"a\"\nRules[0].Tags=[\"x\"]", DisplayName = "weak-tags-string")]
    [DataRow("[[rules]]\nid = \"a\"\ntags = [{a = 1}, {}]\n", "settings: {\"config\"=s\"\",\"rules\"=[{\"id\"=s\"a\",\"tags\"=[{\"a\"=i1},{}]}]}\nDecode: 2 error(s) decoding:\n\n* 'Rules[0].Tags[0]' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[a:1]'\n* 'Rules[0].Tags[1]' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[]'", DisplayName = "weak-tags-table-array")]
    [DataRow("title = [\"a\"]\n", "settings: {\"config\"=s\"\",\"title\"=[s\"a\"]}\nDecode: 1 error(s) decoding:\n\n* 'Title' expected type 'string', got unconvertible type '[]interface {}', value: '[a]'", DisplayName = "weak-title-array")]
    [DataRow("title = 1\n", "settings: {\"config\"=s\"\",\"title\"=i1}\nTitle=\"1\"", DisplayName = "weak-title-int")]
    [DataRow("[title]\na = 1\n", "settings: {\"config\"=s\"\",\"title\"={\"a\"=i1}}\nDecode: 1 error(s) decoding:\n\n* 'Title' expected type 'string', got unconvertible type 'map[string]interface {}', value: 'map[a:1]'", DisplayName = "weak-title-table")]
    public void ReadMatchesGitleaks(string toml, string expected)
    {
        Assert.AreEqual(expected, Read(Encoding.UTF8.GetBytes(toml)));
    }

    /// <summary>
    /// Verifies that the embedded Gitleaks default config decodes field for field as Gitleaks decodes it.
    /// </summary>
    [TestMethod]
    public void EmbeddedGitleaksConfigMatchesGitleaks()
    {
        Assert.IsTrue(GitleaksViperConfigReader.TryRead(Encoding.UTF8.GetBytes(EmbeddedGitleaksConfig.Toml), out GitleaksViperConfig? config, out GitleaksViperConfigError? error), error?.Message);

        Assert.HasCount(222, config.Rules!);
        string dump = GoTomlTestDump.Config(config);
        Assert.AreEqual(EmbeddedGitleaksConfigDumpSha256, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(dump))));
    }

    /// <summary>
    /// Verifies that the embedded Picket configs read as Gitleaks reads them.
    /// </summary>
    [TestMethod]
    public void EmbeddedPicketConfigsRead()
    {
        foreach (string toml in new[] { EmbeddedPicketConfig.Toml, EmbeddedPicketStrictConfig.Toml, EmbeddedPicketExperimentalConfig.Toml })
        {
            Assert.IsTrue(GitleaksViperConfigReader.TryRead(Encoding.UTF8.GetBytes(toml), out GitleaksViperConfig? config, out GitleaksViperConfigError? error), error?.Message);
            Assert.IsNotNull(config.Rules);
        }
    }

    /// <summary>
    /// Verifies that the <c>config</c> settings key holds the <c>--config</c> flag value when the flag was set, as
    /// Gitleaks' bound flag makes it.
    /// </summary>
    [TestMethod]
    public void ConfigFlagValueReplacesConfigKey()
    {
        byte[] toml = "config = \"doc.toml\"\n[[rules]]\nid = \"a\"\n"u8.ToArray();

        Assert.IsTrue(GitleaksViperConfigReader.TryRead(toml, out GitleaksViperConfig? unflagged, out GitleaksViperConfigError? error), error?.Message);
        Assert.IsTrue(GitleaksViperConfigReader.TryRead(toml, "flag.toml", out GitleaksViperConfig? flagged, out error), error?.Message);

        Assert.AreEqual("doc.toml", unflagged.Settings["config"]);
        Assert.AreEqual("flag.toml", flagged.Settings["config"]);
        Assert.AreEqual("a", flagged.Rules![0].ID);
    }

    /// <summary>
    /// Verifies that the lowercased tables behind the config, its rules, and its allowlists keep keys Gitleaks ignores.
    /// </summary>
    [TestMethod]
    public void RawTablesKeepKeysGitleaksIgnores()
    {
        byte[] toml = "Foo = 1\n[[rules]]\nid = \"a\"\nPreFilter = [\"y\"]\n[rules.Verify]\nURL = \"x\"\n[[rules.allowlists]]\nNote = \"n\"\n[allowlist]\nextra = true\n"u8.ToArray();

        Assert.IsTrue(GitleaksViperConfigReader.TryRead(toml, out GitleaksViperConfig? config, out GitleaksViperConfigError? error), error?.Message);

        Assert.AreEqual(1L, config.Settings["foo"]);
        GitleaksViperRule rule = config.Rules![0];
        Assert.IsNotNull(rule.Raw);
        Assert.AreEqual("{\"allowlists\"=[{\"note\"=s\"n\"}],\"id\"=s\"a\",\"prefilter\"=[s\"y\"],\"verify\"={\"url\"=s\"x\"}}", GoTomlTestDump.Value(rule.Raw));
        Assert.AreEqual("n", rule.Allowlists![0].Raw!["note"]);
        Assert.IsTrue((bool)config.AllowList!.Raw!["extra"]);
    }

    /// <summary>
    /// Verifies that a viper panic is reported with its Go text.
    /// </summary>
    [TestMethod]
    public void NegativeSliceIndexReportsPanic()
    {
        Assert.IsFalse(GitleaksViperConfigReader.TryRead("\"x.a\" = [1,2]\n[x]\n\"a.-1\" = 3\n"u8, out _, out GitleaksViperConfigError? error));

        Assert.AreEqual(GitleaksViperConfigErrorKind.Panic, error.Kind);
        Assert.AreEqual("runtime error: index out of range [-1]", error.Message);
    }

    private static string Read(byte[] toml)
    {
        if (GitleaksViperConfigReader.TryRead(toml, out GitleaksViperConfig? config, out GitleaksViperConfigError? error))
        {
            return "settings: " + GoTomlTestDump.Value(config.Settings) + "\n" + GoTomlTestDump.CompactConfig(config);
        }

        if (error.Kind != GitleaksViperConfigErrorKind.Decode)
        {
            return error.Kind + ": " + error.Message;
        }

        Assert.IsTrue(GoTomlParser.TryParse(toml, out GoTomlTable? document, out string? parseError), parseError);
        GoTomlTable settings = GitleaksViperSettings.AllSettings(GitleaksViperSettings.Insensitivise(document), configFlagValue: null);
        return "settings: " + GoTomlTestDump.Value(settings) + "\nDecode: " + error.Message;
    }
}
