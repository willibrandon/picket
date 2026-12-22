using Picket.Engine;
using System.Buffers;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Converts test text to Go bytes and formats decoded Go JSON values the way the Go capture harness printed them, so
/// expectations captured from Go compare as text.
/// </summary>
/// <remarks>
/// <para>
/// Test text writes each byte that is not valid UTF-8 as a private-use character from U+F780 to U+F7FF, whose low
/// byte is the byte; attribute strings cannot carry the lone surrogates <see cref="GitleaksText" /> uses.
/// </para>
/// <para>
/// Strings are quoted with <c>strconv.QuoteToASCII</c> and floats with <c>strconv.FormatFloat(f, 'g', -1, bits)</c>.
/// Findings list only fields that differ from Go's zero value, as <c>{Name:value ...}</c>, with nested pointers as
/// <c>&amp;{...}</c>, nil slices omitted, and <c>Bytes</c> in hex.
/// </para>
/// </remarks>
internal static class GoJsonTestFormatter
{
    private const char FirstRawByte = '\uF780';
    private const char LastRawByte = '\uF7FF';

    /// <summary>
    /// Converts test text to bytes: UTF-8, except that U+F780 to U+F7FF stand for the bytes 0x80 to 0xFF.
    /// </summary>
    /// <param name="text">The text.</param>
    /// <returns>The bytes.</returns>
    internal static byte[] Bytes(string text)
    {
        var bytes = new List<byte>(text.Length);
        Span<byte> buffer = stackalloc byte[4];
        for (int index = 0; index < text.Length; index++)
        {
            char current = text[index];
            if (current is >= FirstRawByte and <= LastRawByte)
            {
                bytes.Add((byte)(current - 0xF700));
                continue;
            }

            Rune.DecodeFromUtf16(text.AsSpan(index), out Rune rune, out int consumed);
            int length = rune.EncodeToUtf8(buffer);
            for (int offset = 0; offset < length; offset++)
            {
                bytes.Add(buffer[offset]);
            }

            index += consumed - 1;
        }

        return [.. bytes];
    }

    /// <summary>
    /// Converts bytes to test text, the inverse of <see cref="Bytes" />.
    /// </summary>
    /// <param name="bytes">The bytes.</param>
    /// <returns>The text.</returns>
    internal static string Text(ReadOnlySpan<byte> bytes)
    {
        var builder = new StringBuilder(bytes.Length);
        while (!bytes.IsEmpty)
        {
            if (Rune.DecodeFromUtf8(bytes, out Rune rune, out int consumed) == OperationStatus.Done)
            {
                builder.Append(rune.ToString());
                bytes = bytes[consumed..];
                continue;
            }

            builder.Append((char)(0xF700 + bytes[0]));
            bytes = bytes[1..];
        }

        return builder.ToString();
    }

    /// <summary>
    /// Formats a decoded <c>interface{}</c> tree.
    /// </summary>
    /// <param name="node">The node.</param>
    /// <returns>The text.</returns>
    internal static string FormatNode(GoJsonNode node)
    {
        var builder = new StringBuilder();
        AppendNode(builder, node);
        return builder.ToString();
    }

    /// <summary>
    /// Formats decoded findings, or <c>nil</c> for a nil slice.
    /// </summary>
    /// <param name="findings">The findings.</param>
    /// <returns>The text.</returns>
    internal static string FormatFindings(List<GoJsonFinding>? findings)
    {
        if (findings is null)
        {
            return "nil";
        }

        var builder = new StringBuilder("[");
        for (int index = 0; index < findings.Count; index++)
        {
            if (index > 0)
            {
                builder.Append(',');
            }

            builder.Append(FormatFinding(findings[index]));
        }

        return builder.Append(']').ToString();
    }

    /// <summary>
    /// Quotes bytes as Go's <c>strconv.QuoteToASCII</c> does.
    /// </summary>
    /// <param name="value">The bytes.</param>
    /// <returns>The quoted ASCII text.</returns>
    internal static string Quote(ReadOnlySpan<byte> value)
    {
        return Encoding.ASCII.GetString(GoStrconv.QuoteToAscii(value));
    }

    private static void AppendNode(StringBuilder builder, GoJsonNode node)
    {
        switch (node.Kind)
        {
            case GoJsonKind.Null:
                builder.Append("null");
                break;
            case GoJsonKind.Bool:
                builder.Append(node.BoolValue ? "true" : "false");
                break;
            case GoJsonKind.Float64:
                builder.Append(GoStrconv.FormatFloat(node.FloatValue, 'g', -1, 64));
                break;
            case GoJsonKind.String:
                builder.Append(Quote(node.Data));
                break;
            case GoJsonKind.Array:
                builder.Append('[');
                for (int index = 0; index < node.Elements!.Count; index++)
                {
                    if (index > 0)
                    {
                        builder.Append(',');
                    }

                    AppendNode(builder, node.Elements[index]);
                }

                builder.Append(']');
                break;
            case GoJsonKind.Object:
                builder.Append('{');
                for (int index = 0; index < node.Members!.Count; index++)
                {
                    if (index > 0)
                    {
                        builder.Append(',');
                    }

                    builder.Append(Quote(node.Members[index].Key)).Append(':');
                    AppendNode(builder, node.Members[index].Value);
                }

                builder.Append('}');
                break;
            default:
                throw new InvalidOperationException($"Decoding does not produce {node.Kind} nodes.");
        }
    }

    private static string FormatFinding(GoJsonFinding finding)
    {
        var fields = new List<string>();
        AddString(fields, "RuleID", finding.RuleId);
        AddString(fields, "Description", finding.Description);
        AddInt(fields, "StartLine", finding.StartLine);
        AddInt(fields, "EndLine", finding.EndLine);
        AddInt(fields, "StartColumn", finding.StartColumn);
        AddInt(fields, "EndColumn", finding.EndColumn);
        AddString(fields, "Match", finding.Match);
        AddString(fields, "Secret", finding.Secret);
        AddString(fields, "File", finding.File);
        AddString(fields, "SymlinkFile", finding.SymlinkFile);
        AddString(fields, "Commit", finding.Commit);
        AddString(fields, "Link", finding.Link);
        if (BitConverter.SingleToUInt32Bits(finding.Entropy) != 0)
        {
            fields.Add("Entropy:" + GoStrconv.FormatFloat(finding.Entropy, 'g', -1, 32));
        }

        AddString(fields, "Author", finding.Author);
        AddString(fields, "Email", finding.Email);
        AddString(fields, "Date", finding.Date);
        AddString(fields, "Message", finding.Message);
        if (finding.Tags is { } tags)
        {
            fields.Add("Tags:[" + string.Join(',', tags.Select(tag => Quote(Encoding.UTF8.GetBytes(tag)))) + "]");
        }

        AddString(fields, "Fingerprint", finding.Fingerprint);
        if (finding.Fragment is { } fragment)
        {
            fields.Add("Fragment:" + FormatFragment(fragment));
        }

        return "{" + string.Join(' ', fields) + "}";
    }

    private static string FormatFragment(GoJsonFragment fragment)
    {
        var fields = new List<string>();
        AddString(fields, "Raw", fragment.Raw);
        if (fragment.Bytes is { } bytes)
        {
            fields.Add("Bytes:0x" + Convert.ToHexStringLower(bytes));
        }

        AddString(fields, "FilePath", fragment.FilePath);
        AddString(fields, "SymlinkFile", fragment.SymlinkFile);
        AddString(fields, "CommitSHA", fragment.CommitSha);
        AddInt(fields, "StartLine", fragment.StartLine);
        if (fragment.CommitInfo is { } commitInfo)
        {
            var commitFields = new List<string>();
            AddString(commitFields, "AuthorEmail", commitInfo.AuthorEmail);
            AddString(commitFields, "AuthorName", commitInfo.AuthorName);
            AddString(commitFields, "Date", commitInfo.Date);
            AddString(commitFields, "Message", commitInfo.Message);
            if (commitInfo.Remote is { } remote)
            {
                var remoteFields = new List<string>();
                AddInt(remoteFields, "Platform", remote.Platform);
                AddString(remoteFields, "Url", remote.Url);
                commitFields.Add("Remote:&{" + string.Join(' ', remoteFields) + "}");
            }

            AddString(commitFields, "SHA", commitInfo.Sha);
            fields.Add("CommitInfo:&{" + string.Join(' ', commitFields) + "}");
        }

        if (fragment.InheritedFromFinding)
        {
            fields.Add("InheritedFromFinding:true");
        }

        return "&{" + string.Join(' ', fields) + "}";
    }

    private static void AddString(List<string> fields, string name, string value)
    {
        if (value.Length > 0)
        {
            fields.Add(name + ":" + Quote(Encoding.UTF8.GetBytes(value)));
        }
    }

    private static void AddInt(List<string> fields, string name, long value)
    {
        if (value != 0)
        {
            fields.Add(name + ":" + GoStrconv.FormatInt(value));
        }
    }
}
