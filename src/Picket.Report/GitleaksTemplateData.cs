using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Builds the []report.Finding value Gitleaks passes to report templates.
/// </summary>
internal static class GitleaksTemplateData
{
    private static readonly GoType s_string = GoType.String;
    private static readonly GoType s_int = GoType.Int;
    private static readonly GoType s_strings = GoType.SliceOf(GoType.String);

    static GitleaksTemplateData()
    {
        GoType platform = GoType.CreateNamed("scm.Platform", GoKind.Int);
        RemoteInfoType = GoType.CreateStruct(
            "sources.RemoteInfo",
            new GoStructField("Platform", platform),
            new GoStructField("Url", s_string));
        CommitInfoType = GoType.CreateStruct(
            "sources.CommitInfo",
            new GoStructField("AuthorEmail", s_string),
            new GoStructField("AuthorName", s_string),
            new GoStructField("Date", s_string),
            new GoStructField("Message", s_string),
            new GoStructField("Remote", RemoteInfoType.PointerTo()),
            new GoStructField("SHA", s_string));
        FragmentType = GoType.CreateStruct(
            "sources.Fragment",
            new GoStructField("Raw", s_string),
            new GoStructField("Bytes", GoType.SliceOf(GoType.Uint8)),
            new GoStructField("FilePath", s_string),
            new GoStructField("SymlinkFile", s_string),
            new GoStructField("WindowsFilePath", s_string, "-"),
            new GoStructField("CommitSHA", s_string),
            new GoStructField("StartLine", s_int),
            new GoStructField("CommitInfo", CommitInfoType.PointerTo()),
            new GoStructField("InheritedFromFinding", GoType.Bool));
        RequiredFindingType = GoType.CreateStruct(
            "report.RequiredFinding",
            new GoStructField("RuleID", s_string),
            new GoStructField("StartLine", s_int),
            new GoStructField("EndLine", s_int),
            new GoStructField("StartColumn", s_int),
            new GoStructField("EndColumn", s_int),
            new GoStructField("Line", s_string, "-"),
            new GoStructField("Match", s_string),
            new GoStructField("Secret", s_string));
        FindingType = GoType.CreateStruct(
            "report.Finding",
            new GoStructField("RuleID", s_string),
            new GoStructField("Description", s_string),
            new GoStructField("StartLine", s_int),
            new GoStructField("EndLine", s_int),
            new GoStructField("StartColumn", s_int),
            new GoStructField("EndColumn", s_int),
            new GoStructField("Line", s_string, "-"),
            new GoStructField("Match", s_string),
            new GoStructField("Secret", s_string),
            new GoStructField("File", s_string),
            new GoStructField("SymlinkFile", s_string),
            new GoStructField("Commit", s_string),
            new GoStructField("Link", s_string, ",omitempty"),
            new GoStructField("Entropy", GoType.Float32),
            new GoStructField("Author", s_string),
            new GoStructField("Email", s_string),
            new GoStructField("Date", s_string),
            new GoStructField("Message", s_string),
            new GoStructField("Tags", s_strings),
            new GoStructField("Fingerprint", s_string),
            new GoStructField("Fragment", FragmentType.PointerTo(), ",omitempty"),
            new GoStructField("requiredFindings", GoType.SliceOf(RequiredFindingType.PointerTo())));
        FindingType.AddMethod(new GoMethod(
            "AddRequiredFindings",
            pointerReceiver: true,
            new GoFuncSignature([GoType.SliceOf(RequiredFindingType.PointerTo())], isVariadic: false, []),
            static (_, _) => throw new InvalidOperationException("unreachable")));
        FindingType.AddMethod(new GoMethod(
            "PrintRequiredFindings",
            pointerReceiver: true,
            new GoFuncSignature([], isVariadic: false, []),
            static (_, _) => throw new InvalidOperationException("unreachable")));
        FindingType.AddMethod(new GoMethod(
            "Redact",
            pointerReceiver: true,
            new GoFuncSignature([GoType.Uint], isVariadic: false, []),
            static (_, _) => throw new InvalidOperationException("unreachable")));
        FindingsType = GoType.SliceOf(FindingType);
    }

    /// <summary>Gets the report.Finding struct type.</summary>
    public static GoType FindingType { get; }

    /// <summary>Gets the []report.Finding type.</summary>
    public static GoType FindingsType { get; }

    /// <summary>Gets the report.RequiredFinding struct type.</summary>
    public static GoType RequiredFindingType { get; }

    /// <summary>Gets the sources.Fragment struct type.</summary>
    public static GoType FragmentType { get; }

    /// <summary>Gets the sources.CommitInfo struct type.</summary>
    public static GoType CommitInfoType { get; }

    /// <summary>Gets the sources.RemoteInfo struct type.</summary>
    public static GoType RemoteInfoType { get; }

    /// <summary>
    /// Builds the template data. Findings of the same rule without decoding
    /// share one Tags backing array, as they share the rule's slice in Gitleaks.
    /// </summary>
    public static GoValue Create(IReadOnlyList<Finding> findings)
    {
        var sharedTags = new Dictionary<string, GoValue>(StringComparer.Ordinal);
        var elements = new GoValue[findings.Count];
        for (int i = 0; i < findings.Count; i++)
        {
            elements[i] = CreateFinding(findings[i], sharedTags);
        }

        return GoValue.FromSlice(FindingsType, GoSlice.Create(elements));
    }

    private static GoValue CreateFinding(Finding finding, Dictionary<string, GoValue> sharedTags)
    {
        GoValue tags;
        if (finding.DecodePath.Count == 0)
        {
            string key = finding.RuleID + "\0" + string.Join("\0", finding.Tags);
            if (!sharedTags.TryGetValue(key, out tags))
            {
                tags = CreateStrings(finding.Tags);
                sharedTags.Add(key, tags);
            }
        }
        else
        {
            tags = CreateStrings(finding.Tags);
        }

        GoValue required = GoValue.Zero(GoType.SliceOf(RequiredFindingType.PointerTo()));
        if (finding.RequiredFindings.Count > 0)
        {
            var pointers = new GoValue[finding.RequiredFindings.Count];
            for (int i = 0; i < pointers.Length; i++)
            {
                RequiredFinding requiredFinding = finding.RequiredFindings[i];
                GoValue target = GoValue.FromStruct(
                    RequiredFindingType,
                    Text(requiredFinding.RuleID),
                    GoValue.FromInt(requiredFinding.StartLine),
                    GoValue.FromInt(0),
                    GoValue.FromInt(0),
                    GoValue.FromInt(0),
                    Text(string.Empty),
                    Text(string.Empty),
                    Text(requiredFinding.Secret));
                pointers[i] = GoValue.PointerTo(target);
            }

            required = GoValue.FromSlice(GoType.SliceOf(RequiredFindingType.PointerTo()), GoSlice.Create(pointers));
        }

        return GoValue.FromStruct(
            FindingType,
            Text(finding.RuleID),
            Text(finding.Description),
            GoValue.FromInt(finding.StartLine),
            GoValue.FromInt(finding.EndLine),
            GoValue.FromInt(finding.StartColumn),
            GoValue.FromInt(finding.EndColumn),
            Text(finding.Line),
            Text(finding.Match),
            Text(finding.Secret),
            Text(finding.File),
            Text(finding.SymlinkFile),
            Text(finding.Commit),
            Text(finding.Link),
            GoValue.FromFloat(GoType.Float32, finding.Entropy),
            Text(finding.Author),
            Text(finding.Email),
            Text(finding.Date),
            Text(finding.Message),
            tags,
            Text(finding.Fingerprint),
            GoValue.FromPointer(FragmentType.PointerTo(), null),
            required);
    }

    private static GoValue Text(string value)
    {
        return GoValue.FromString(GitleaksText.GetBytes(value));
    }

    private static GoValue CreateStrings(IReadOnlyList<string> values)
    {
        var elements = new GoValue[values.Count];
        for (int i = 0; i < elements.Length; i++)
        {
            elements[i] = Text(values[i]);
        }

        return GoValue.FromSlice(s_strings, GoSlice.Create(elements));
    }
}
