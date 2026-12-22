using Picket.Engine;
using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace Picket;

/// <summary>
/// Reads the first record of a value the way pflag's string-slice flags do, with Go 1.24 <c>encoding/csv</c>
/// default reader settings (src/encoding/csv/reader.go readRecord).
/// </summary>
internal static class GoCsvRecordReader
{
    private const string BareQuote = "bare \" in non-quoted-field";
    private const string ExtraneousQuote = "extraneous or missing \" in quoted-field";

    /// <summary>
    /// Reads the first CSV record from a flag value; an empty value is an empty list (pflag readAsCSV).
    /// </summary>
    internal static bool TryRead(string value, [NotNullWhen(true)] out List<string>? fields, [NotNullWhen(false)] out string? error)
    {
        fields = [];
        error = null;
        if (value.Length == 0)
        {
            return true;
        }

        byte[] input = GitleaksText.GetBytes(value);
        int offset = 0;
        int numLine = 0;
        bool eof = ReadLine(input, ref offset, ref numLine, out byte[] line);
        while (!eof && line.Length == LengthNL(line))
        {
            eof = ReadLine(input, ref offset, ref numLine, out line);
        }

        if (eof && line.Length == 0)
        {
            fields = null;
            error = "EOF";
            return false;
        }

        // ReadLine reports EOF only for an empty final read, and readRecord clears EOF after reading a continuation
        // line, so a quoted field that never closes always ends in the missing-quote error.
        int recLine = numLine;
        var record = new List<byte>();
        var indexes = new List<int>();
        int posLine = numLine;
        int posCol = 1;
        ReadOnlySpan<byte> rest = line;
        while (true)
        {
            if (rest.Length == 0 || rest[0] != (byte)'"')
            {
                int i = rest.IndexOf((byte)',');
                ReadOnlySpan<byte> field = i >= 0 ? rest[..i] : rest[..(rest.Length - LengthNL(rest))];
                int quote = field.IndexOf((byte)'"');
                if (quote >= 0)
                {
                    error = FormatError(recLine, numLine, posCol + quote, BareQuote);
                    break;
                }

                record.AddRange(field);
                indexes.Add(record.Count);
                if (i >= 0)
                {
                    rest = rest[(i + 1)..];
                    posCol += i + 1;
                    continue;
                }

                break;
            }

            rest = rest[1..];
            posCol++;
            bool done = false;
            bool next = false;
            while (true)
            {
                int i = rest.IndexOf((byte)'"');
                if (i >= 0)
                {
                    record.AddRange(rest[..i]);
                    rest = rest[(i + 1)..];
                    posCol += i + 1;
                    if (rest.Length > 0 && rest[0] == (byte)'"')
                    {
                        record.Add((byte)'"');
                        rest = rest[1..];
                        posCol++;
                    }
                    else if (rest.Length > 0 && rest[0] == (byte)',')
                    {
                        rest = rest[1..];
                        posCol++;
                        indexes.Add(record.Count);
                        next = true;
                        break;
                    }
                    else if (LengthNL(rest) == rest.Length)
                    {
                        indexes.Add(record.Count);
                        done = true;
                        break;
                    }
                    else
                    {
                        error = FormatError(recLine, numLine, posCol - 1, ExtraneousQuote);
                        done = true;
                        break;
                    }
                }
                else if (rest.Length > 0)
                {
                    record.AddRange(rest);
                    posCol += rest.Length;
                    _ = ReadLine(input, ref offset, ref numLine, out byte[] nextLine);
                    rest = nextLine;
                    if (nextLine.Length > 0)
                    {
                        posLine++;
                        posCol = 1;
                    }
                }
                else
                {
                    error = FormatError(recLine, posLine, posCol, ExtraneousQuote);
                    done = true;
                    break;
                }
            }

            if (next && error is null)
            {
                continue;
            }

            if (done)
            {
                break;
            }
        }

        if (error is not null)
        {
            fields = null;
            return false;
        }

        byte[] bytes = [.. record];
        int previous = 0;
        foreach (int index in indexes)
        {
            fields.Add(GitleaksText.Decode(bytes.AsSpan(previous, index - previous)));
            previous = index;
        }

        return true;
    }

    private static string FormatError(int startLine, int line, int column, string reason)
    {
        var builder = new StringBuilder();
        if (startLine != line)
        {
            builder.Append("record on line ").Append(startLine).Append("; ");
        }

        builder.Append("parse error on line ").Append(line).Append(", column ").Append(column).Append(": ").Append(reason);
        return builder.ToString();
    }

    /// <summary>
    /// Reads one line as csv.Reader.readLine does, folding a trailing CRLF to LF and dropping a CR before EOF.
    /// </summary>
    /// <returns><see langword="true" /> when the read hit EOF with nothing left (Go's io.EOF).</returns>
    private static bool ReadLine(byte[] input, ref int offset, ref int numLine, out byte[] line)
    {
        numLine++;
        if (offset >= input.Length)
        {
            line = [];
            return true;
        }

        int newline = Array.IndexOf(input, (byte)'\n', offset);
        int end = newline < 0 ? input.Length : newline + 1;
        byte[] read = input[offset..end];
        offset = end;
        if (newline < 0 && read.Length > 0 && read[^1] == (byte)'\r')
        {
            read = read[..^1];
        }

        int n = read.Length;
        if (n >= 2 && read[n - 2] == (byte)'\r' && read[n - 1] == (byte)'\n')
        {
            read = [.. read[..(n - 2)], (byte)'\n'];
        }

        line = read;
        return false;
    }

    private static int LengthNL(ReadOnlySpan<byte> line)
    {
        return line.Length > 0 && line[^1] == (byte)'\n' ? 1 : 0;
    }
}
