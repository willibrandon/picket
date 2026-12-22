using System.Text;

namespace Picket.Engine;

/// <summary>
/// Decodes a Gitleaks baseline as <c>json.Unmarshal(bytes, &amp;previousFindings)</c> does in Gitleaks 8.30.1, where
/// <c>previousFindings</c> is a <c>[]report.Finding</c>.
/// </summary>
/// <remarks>
/// <para>
/// This follows the reflection decoder of Go's <c>encoding/json</c> for these struct types: keys match field names
/// exactly or else case-insensitively with Unicode simple folding, unknown keys are skipped, <c>null</c> clears
/// slices and pointers and leaves other fields alone, numbers must fit the field, a later duplicate key decodes into
/// the value an earlier one left (reusing slice elements and pointed-to structs), and type mismatches are recorded
/// and skipped so that decoding continues and the first one is returned.
/// </para>
/// <para>
/// Slices keep Go's backing-array behavior: shrinking a slice keeps the dropped elements, and a later longer
/// array whose elements are <c>null</c> exposes them again.
/// </para>
/// </remarks>
internal ref struct GoJsonFindingDecoder
{
    private const string FindingType = "report.Finding";

    private static readonly string[] s_findingFields =
    [
        "RuleID", "Description", "StartLine", "EndLine", "StartColumn", "EndColumn", "Match", "Secret", "File",
        "SymlinkFile", "Commit", "Link", "Entropy", "Author", "Email", "Date", "Message", "Tags", "Fingerprint",
        "Fragment",
    ];

    private static readonly string[] s_fragmentFields =
    [
        "Raw", "Bytes", "FilePath", "SymlinkFile", "CommitSHA", "StartLine", "CommitInfo", "InheritedFromFinding",
    ];

    private static readonly string[] s_commitInfoFields = ["AuthorEmail", "AuthorName", "Date", "Message", "Remote", "SHA"];

    private static readonly string[] s_remoteInfoFields = ["Platform", "Url"];

    private readonly List<string> _fieldStack = [];
    private readonly Dictionary<List<string>, List<string>> _stringBacking = [];
    private readonly Dictionary<byte[], List<byte>> _byteBacking = [];
    private GoJsonReader _reader;
    private string? _structName;
    private GoJsonError? _error;

    private GoJsonFindingDecoder(ReadOnlySpan<byte> data)
    {
        _reader = new GoJsonReader(data);
    }

    /// <summary>
    /// Decodes a baseline document into <c>[]report.Finding</c>.
    /// </summary>
    /// <param name="data">The document.</param>
    /// <param name="findings">
    /// The findings on success: <see langword="null" /> for a JSON <c>null</c> (a nil slice), otherwise one entry per
    /// array element with only the fields Go sets.
    /// </param>
    /// <param name="error">The error Go returns: a syntax error, the first type mismatch, or a base64 error.</param>
    /// <returns><see langword="true" /> when Go returns no error.</returns>
    internal static bool TryUnmarshalFindings(ReadOnlySpan<byte> data, out List<GoJsonFinding>? findings, out GoJsonError? error)
    {
        error = GoJsonScanner.CheckValid(data);
        if (error is not null)
        {
            findings = null;
            return false;
        }

        var decoder = new GoJsonFindingDecoder(data);
        findings = decoder.ReadFindings();
        error = decoder._error;
        if (error is not null)
        {
            findings = null;
            return false;
        }

        return true;
    }

    /// <summary>
    /// Folds a key as Go's <c>foldName</c> does, so that two keys fold equally exactly when <c>bytes.EqualFold</c>
    /// reports them equal.
    /// </summary>
    /// <param name="key">The key bytes.</param>
    /// <returns>The folded bytes.</returns>
    internal static byte[] FoldName(ReadOnlySpan<byte> key)
    {
        var builder = new GoByteBuilder(key.Length);
        int index = 0;
        while (index < key.Length)
        {
            byte value = key[index];
            if (value < GoUtf8.RuneSelf)
            {
                builder.Append(value is >= (byte)'a' and <= (byte)'z' ? (byte)(value - ('a' - 'A')) : value);
                index++;
                continue;
            }

            int rune = GoUtf8.DecodeRune(key[index..], out int size);
            while (true)
            {
                // The smallest rune in the rune's case-folding orbit.
                int next = GoUnicode.SimpleFold(rune);
                if (next <= rune)
                {
                    rune = next;
                    break;
                }

                rune = next;
            }

            builder.AppendRune(rune);
            index += size;
        }

        return builder.ToArray();
    }

    private static int MatchField(byte[] key, string[] fields)
    {
        for (int index = 0; index < fields.Length; index++)
        {
            if (EqualsAscii(key, fields[index]))
            {
                return index;
            }
        }

        // Field names are ASCII, so their folded form is their upper-case form.
        byte[] folded = FoldName(key);
        for (int index = 0; index < fields.Length; index++)
        {
            if (EqualsAscii(folded, fields[index], upperCase: true))
            {
                return index;
            }
        }

        return -1;
    }

    private static bool EqualsAscii(ReadOnlySpan<byte> bytes, string text, bool upperCase = false)
    {
        if (bytes.Length != text.Length)
        {
            return false;
        }

        for (int index = 0; index < bytes.Length; index++)
        {
            char expected = upperCase ? char.ToUpperInvariant(text[index]) : text[index];
            if (bytes[index] != expected)
            {
                return false;
            }
        }

        return true;
    }

    private List<GoJsonFinding>? ReadFindings()
    {
        _reader.SkipSpace();
        if (_reader.Current == 'n')
        {
            _reader.ReadLiteral();
            return null;
        }

        if (_reader.Current != '[')
        {
            Reject("[]report.Finding");
            return null;
        }

        _reader.Advance();
        var findings = new List<GoJsonFinding>();
        _reader.SkipSpace();
        if (_reader.Current == ']')
        {
            _reader.Advance();
            return findings;
        }

        while (true)
        {
            var finding = new GoJsonFinding();
            findings.Add(finding);
            _reader.SkipSpace();
            switch (_reader.Current)
            {
                case (byte)'{':
                    ReadObject("Finding", s_findingFields, finding);
                    break;
                case (byte)'n':
                    _reader.ReadLiteral();
                    break;
                default:
                    Reject(FindingType);
                    break;
            }

            if (ReadSeparatorIsEnd())
            {
                return findings;
            }
        }
    }

    private bool ReadSeparatorIsEnd()
    {
        _reader.SkipSpace();
        byte separator = _reader.Current;
        _reader.Advance();
        return separator != ',';
    }

    private void ReadObject(string structName, string[] fields, object target)
    {
        _reader.Advance();
        string? originalStruct = _structName;
        int originalDepth = _fieldStack.Count;
        _reader.SkipSpace();
        if (_reader.Current == '}')
        {
            _reader.Advance();
            return;
        }

        while (true)
        {
            byte[] key = _reader.ReadKey();
            int field = MatchField(key, fields);
            if (field < 0)
            {
                _reader.SkipValue();
            }
            else
            {
                _structName = structName;
                _fieldStack.Add(fields[field]);
                ReadField(target, field);
            }

            _fieldStack.RemoveRange(originalDepth, _fieldStack.Count - originalDepth);
            _structName = originalStruct;
            if (ReadSeparatorIsEnd())
            {
                return;
            }
        }
    }

    private void ReadField(object target, int field)
    {
        switch (target)
        {
            case GoJsonFinding finding:
                ReadFindingField(finding, field);
                break;
            case GoJsonFragment fragment:
                ReadFragmentField(fragment, field);
                break;
            case GoJsonCommitInfo commitInfo:
                ReadCommitInfoField(commitInfo, field);
                break;
            case GoJsonRemoteInfo remoteInfo:
                if (field == 0)
                {
                    remoteInfo.Platform = ReadInt(remoteInfo.Platform, "scm.Platform");
                }
                else
                {
                    remoteInfo.Url = ReadString(remoteInfo.Url);
                }

                break;
        }
    }

    private void ReadFindingField(GoJsonFinding finding, int field)
    {
        switch (field)
        {
            case 0:
                finding.RuleId = ReadString(finding.RuleId);
                break;
            case 1:
                finding.Description = ReadString(finding.Description);
                break;
            case 2:
                finding.StartLine = ReadInt(finding.StartLine, "int");
                break;
            case 3:
                finding.EndLine = ReadInt(finding.EndLine, "int");
                break;
            case 4:
                finding.StartColumn = ReadInt(finding.StartColumn, "int");
                break;
            case 5:
                finding.EndColumn = ReadInt(finding.EndColumn, "int");
                break;
            case 6:
                finding.Match = ReadString(finding.Match);
                break;
            case 7:
                finding.Secret = ReadString(finding.Secret);
                break;
            case 8:
                finding.File = ReadString(finding.File);
                break;
            case 9:
                finding.SymlinkFile = ReadString(finding.SymlinkFile);
                break;
            case 10:
                finding.Commit = ReadString(finding.Commit);
                break;
            case 11:
                finding.Link = ReadString(finding.Link);
                break;
            case 12:
                finding.Entropy = ReadFloat32(finding.Entropy);
                break;
            case 13:
                finding.Author = ReadString(finding.Author);
                break;
            case 14:
                finding.Email = ReadString(finding.Email);
                break;
            case 15:
                finding.Date = ReadString(finding.Date);
                break;
            case 16:
                finding.Message = ReadString(finding.Message);
                break;
            case 17:
                finding.Tags = ReadStringSlice(finding.Tags);
                break;
            case 18:
                finding.Fingerprint = ReadString(finding.Fingerprint);
                break;
            default:
                finding.Fragment = ReadPointer(finding.Fragment, "Fragment", "sources.Fragment", s_fragmentFields);
                break;
        }
    }

    private void ReadFragmentField(GoJsonFragment fragment, int field)
    {
        switch (field)
        {
            case 0:
                fragment.Raw = ReadString(fragment.Raw);
                break;
            case 1:
                fragment.Bytes = ReadByteSlice(fragment.Bytes);
                break;
            case 2:
                fragment.FilePath = ReadString(fragment.FilePath);
                break;
            case 3:
                fragment.SymlinkFile = ReadString(fragment.SymlinkFile);
                break;
            case 4:
                fragment.CommitSha = ReadString(fragment.CommitSha);
                break;
            case 5:
                fragment.StartLine = ReadInt(fragment.StartLine, "int");
                break;
            case 6:
                fragment.CommitInfo = ReadPointer(fragment.CommitInfo, "CommitInfo", "sources.CommitInfo", s_commitInfoFields);
                break;
            default:
                fragment.InheritedFromFinding = ReadBool(fragment.InheritedFromFinding);
                break;
        }
    }

    private void ReadCommitInfoField(GoJsonCommitInfo commitInfo, int field)
    {
        switch (field)
        {
            case 0:
                commitInfo.AuthorEmail = ReadString(commitInfo.AuthorEmail);
                break;
            case 1:
                commitInfo.AuthorName = ReadString(commitInfo.AuthorName);
                break;
            case 2:
                commitInfo.Date = ReadString(commitInfo.Date);
                break;
            case 3:
                commitInfo.Message = ReadString(commitInfo.Message);
                break;
            case 4:
                commitInfo.Remote = ReadPointer(commitInfo.Remote, "RemoteInfo", "sources.RemoteInfo", s_remoteInfoFields);
                break;
            default:
                commitInfo.Sha = ReadString(commitInfo.Sha);
                break;
        }
    }

    private T? ReadPointer<T>(T? current, string structName, string typeName, string[] fields)
        where T : class, new()
    {
        _reader.SkipSpace();
        if (_reader.Current == 'n')
        {
            _reader.ReadLiteral();
            return null;
        }

        // Go allocates the struct before it checks the JSON kind, so even a mismatch leaves it allocated.
        current ??= new T();
        if (_reader.Current == '{')
        {
            ReadObject(structName, fields, current);
        }
        else
        {
            Reject(typeName);
        }

        return current;
    }

    private string ReadString(string current)
    {
        if (!TryReadScalar("string", out ReadOnlySpan<byte> literal))
        {
            return current;
        }

        if (literal[0] == '"')
        {
            return Encoding.UTF8.GetString(GoJsonDecoder.Unquote(literal));
        }

        SaveLiteralTypeError(literal, "string");
        return current;
    }

    private long ReadInt(long current, string typeName)
    {
        if (!TryReadScalar(typeName, out ReadOnlySpan<byte> literal))
        {
            return current;
        }

        if (!IsNumber(literal))
        {
            SaveLiteralTypeError(literal, typeName);
            return current;
        }

        if (GoStrconv.TryParseInt(literal, 10, 64, out long value, out _))
        {
            return value;
        }

        SaveTypeError(NumberText(literal), typeName, _reader.Position);
        return current;
    }

    private byte ReadUInt8(byte current)
    {
        if (!TryReadScalar("uint8", out ReadOnlySpan<byte> literal))
        {
            return current;
        }

        if (!IsNumber(literal))
        {
            SaveLiteralTypeError(literal, "uint8");
            return current;
        }

        if (GoStrconv.TryParseUint(literal, 10, 64, out ulong value, out _) && value <= byte.MaxValue)
        {
            return (byte)value;
        }

        SaveTypeError(NumberText(literal), "uint8", _reader.Position);
        return current;
    }

    private float ReadFloat32(float current)
    {
        if (!TryReadScalar("float32", out ReadOnlySpan<byte> literal))
        {
            return current;
        }

        if (!IsNumber(literal))
        {
            SaveLiteralTypeError(literal, "float32");
            return current;
        }

        if (GoStrconv.TryParseFloat(literal, 32, out double value, out _))
        {
            return (float)value;
        }

        SaveTypeError(NumberText(literal), "float32", _reader.Position);
        return current;
    }

    private bool ReadBool(bool current)
    {
        if (!TryReadScalar("bool", out ReadOnlySpan<byte> literal))
        {
            return current;
        }

        if (literal[0] is (byte)'t' or (byte)'f')
        {
            return literal[0] == 't';
        }

        SaveLiteralTypeError(literal, "bool");
        return current;
    }

    private List<string>? ReadStringSlice(List<string>? current)
    {
        _reader.SkipSpace();
        if (_reader.Current == 'n')
        {
            _reader.ReadLiteral();
            return null;
        }

        if (_reader.Current != '[')
        {
            Reject("[]string");
            return current;
        }

        // Go grows the slice one element at a time; elements past the old length come back from the backing
        // array, so a null element there keeps what an earlier, longer array stored.
        List<string> backing = current is null
            ? []
            : _stringBacking.TryGetValue(current, out List<string>? stored) ? stored : [.. current];
        int length = current?.Count ?? 0;
        int count = 0;
        if (BeginArray())
        {
            do
            {
                if (count >= length)
                {
                    length = count + 1;
                    if (count >= backing.Count)
                    {
                        backing.Add(string.Empty);
                    }
                }

                backing[count] = ReadString(backing[count]);
                count++;
            }
            while (!ReadSeparatorIsEnd());
        }

        if (count == 0)
        {
            return [];
        }

        List<string> slice = backing.GetRange(0, count);
        _stringBacking[slice] = backing;
        return slice;
    }

    private byte[]? ReadByteSlice(byte[]? current)
    {
        _reader.SkipSpace();
        switch (_reader.Current)
        {
            case (byte)'n':
                _reader.ReadLiteral();
                return null;
            case (byte)'"':
                if (GoJsonBase64.TryDecode(GoJsonDecoder.Unquote(_reader.ReadLiteral()), out byte[] decoded, out GoJsonError? error))
                {
                    return decoded;
                }

                _error ??= error;
                return current;
            case (byte)'[':
                break;
            default:
                Reject("[]uint8");
                return current;
        }

        List<byte> backing = current is null
            ? []
            : _byteBacking.TryGetValue(current, out List<byte>? stored) ? stored : [.. current];
        int length = current?.Length ?? 0;
        int count = 0;
        if (BeginArray())
        {
            do
            {
                if (count >= length)
                {
                    length = count + 1;
                    if (count >= backing.Count)
                    {
                        backing.Add(0);
                    }
                }

                backing[count] = ReadUInt8(backing[count]);
                count++;
            }
            while (!ReadSeparatorIsEnd());
        }

        if (count == 0)
        {
            return [];
        }

        byte[] slice = [.. backing.GetRange(0, count)];
        _byteBacking[slice] = backing;
        return slice;
    }

    private bool BeginArray()
    {
        _reader.Advance();
        _reader.SkipSpace();
        if (_reader.Current != ']')
        {
            return true;
        }

        _reader.Advance();
        return false;
    }

    private bool TryReadScalar(string typeName, out ReadOnlySpan<byte> literal)
    {
        // Arrays and objects are mismatches for scalar fields, and null leaves them unchanged.
        _reader.SkipSpace();
        if (_reader.Current is (byte)'[' or (byte)'{')
        {
            Reject(typeName);
            literal = default;
            return false;
        }

        literal = _reader.ReadLiteral();
        return literal[0] != 'n';
    }

    private void Reject(string typeName)
    {
        _reader.SkipSpace();
        switch (_reader.Current)
        {
            case (byte)'[':
                SaveTypeError("array", typeName, _reader.Position + 1);
                _reader.SkipValue();
                return;
            case (byte)'{':
                SaveTypeError("object", typeName, _reader.Position + 1);
                _reader.SkipValue();
                return;
        }

        ReadOnlySpan<byte> literal = _reader.ReadLiteral();
        if (literal[0] != 'n')
        {
            SaveLiteralTypeError(literal, typeName);
        }
    }

    private void SaveLiteralTypeError(ReadOnlySpan<byte> literal, string typeName)
    {
        string value = literal[0] switch
        {
            (byte)'"' => "string",
            (byte)'t' or (byte)'f' => "bool",
            _ => "number",
        };
        SaveTypeError(value, typeName, _reader.Position);
    }

    private static bool IsNumber(ReadOnlySpan<byte> literal)
    {
        return literal[0] is (byte)'-' or (>= (byte)'0' and <= (byte)'9');
    }

    private static string NumberText(ReadOnlySpan<byte> literal)
    {
        return string.Concat("number ", Encoding.ASCII.GetString(literal));
    }

    private void SaveTypeError(string value, string typeName, long offset)
    {
        if (_error is not null)
        {
            return;
        }

        string message = _structName is not null || _fieldStack.Count > 0
            ? string.Concat(
                "json: cannot unmarshal ",
                value,
                " into Go struct field ",
                _structName,
                ".",
                string.Join('.', _fieldStack),
                " of type ",
                typeName)
            : string.Concat("json: cannot unmarshal ", value, " into Go value of type ", typeName);
        _error = new GoJsonError(GoJsonErrorKind.UnmarshalType, message, offset);
    }
}
