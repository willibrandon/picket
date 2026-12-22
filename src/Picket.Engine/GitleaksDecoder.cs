using System.Globalization;
using System.Text;

namespace Picket.Engine;

/// <summary>
/// Reproduces the pinned Gitleaks decoder for strict compatibility scans.
/// </summary>
/// <remarks>
/// <para>
/// Gitleaks finds percent, Unicode, hex, and base64 values with one alternation, leftmost first, and drops a candidate
/// that touches a neighbor of higher precedence before anything is decoded (<c>detect/codec/encodings.go</c>
/// <c>findEncodingMatches</c>). Each remaining value is decoded in place; a value that does not decode is left as it
/// is (<c>detect/codec/decoder.go</c>). Hex and base64 values must decode to printable ASCII, which includes tab, line
/// feed, and carriage return. A percent value must decode every escape to printable ASCII and keeps the text between
/// its escapes. A Unicode value is not checked.
/// </para>
/// <para>
/// Every decoded value records its encoded range in the previous pass and the segments of that pass, so a match can be
/// mapped back to the source with Gitleaks' arithmetic (<c>detect/codec/segment.go</c> <c>toOriginal</c>). Where a
/// match runs past a decoded value, the overflow is added to the encoded range as if the text around it were not
/// encoded, and ranges that only touch count as overlapping.
/// </para>
/// </remarks>
internal static class GitleaksDecoder
{
    private const int MinimumBase64Length = 16;
    private const int MinimumHexLength = 32;
    private const byte NoBase64Value = 0xff;

    /// <summary>
    /// Decodes the original text for the first decoding pass.
    /// </summary>
    /// <param name="input">The original text.</param>
    /// <param name="log">The log of a strict scan, which gets Gitleaks' debug line for each decoded value.</param>
    /// <returns>The decoded pass, or <see langword="null" /> when nothing decodes.</returns>
    internal static DecodedInput? DecodeOriginal(ReadOnlySpan<byte> input, GitleaksLog? log = null)
    {
        List<GitleaksEncodingCandidate> candidates = FindCandidates(input);
        return candidates.Count == 0 ? null : Decode(DecodedInput.CreateOriginal(input), candidates, log);
    }

    /// <summary>
    /// Decodes the text of a decoded pass for the next pass.
    /// </summary>
    /// <param name="input">The decoded pass to decode again.</param>
    /// <param name="log">The log of a strict scan, which gets Gitleaks' debug line for each decoded value.</param>
    /// <returns>The decoded pass, or <see langword="null" /> when nothing decodes.</returns>
    internal static DecodedInput? Decode(DecodedInput input, GitleaksLog? log = null)
    {
        ArgumentNullException.ThrowIfNull(input);

        List<GitleaksEncodingCandidate> candidates = FindCandidates(input.Bytes);
        return candidates.Count == 0 ? null : Decode(input, candidates, log);
    }

    /// <summary>
    /// Returns the segments of a pass whose decoded value overlaps or touches a match.
    /// </summary>
    internal static List<DecodedSegment>? FindTouchingSegments(DecodedInput input, int matchStart, int matchEnd)
    {
        List<DecodedSegment>? segments = null;
        IReadOnlyList<DecodedSegment> passSegments = input.Segments;
        for (int i = DecodedSegment.FindFirstTouching(passSegments, matchStart);
            i < passSegments.Count && passSegments[i].DecodedStart <= matchEnd;
            i++)
        {
            DecodedSegment segment = passSegments[i];
            if (segment.TouchesDecoded(matchStart, matchEnd))
            {
                segments ??= [];
                segments.Add(segment);
            }
        }

        return segments;
    }

    /// <summary>
    /// Maps a range in the text of a pass to the original text, the way Gitleaks maps a match or an encoded value.
    /// </summary>
    /// <param name="segments">The segments to map through, in decoded order; the climb continues through the
    /// predecessors of the first one. Only the segments that touch the range are read.</param>
    /// <param name="start">The start of the range; replaced with the mapped start.</param>
    /// <param name="end">The exclusive end of the range; replaced with the mapped end.</param>
    internal static void MapToOriginal(IReadOnlyList<DecodedSegment> segments, ref int start, ref int end)
    {
        while (segments.Count != 0)
        {
            int encodedStart = 0;
            int encodedEnd = 0;
            for (int i = DecodedSegment.FindFirstTouching(segments, start);
                i < segments.Count && segments[i].DecodedStart <= end;
                i++)
            {
                DecodedSegment segment = segments[i];
                if (!segment.TouchesDecoded(start, end))
                {
                    continue;
                }

                if (segment.DecodedStart <= start && end <= segment.DecodedEnd)
                {
                    start = segment.OriginalStart;
                    end = segment.OriginalEnd;
                    return;
                }

                // Text before or after the decoded value is assumed to be the same length in the pass it came from.
                int candidateStart = segment.EncodedStart + Math.Min(segment.DecodedStart, start) - segment.DecodedStart;
                int candidateEnd = segment.EncodedEnd + Math.Max(segment.DecodedEnd, end) - segment.DecodedEnd;
                if (encodedEnd == 0)
                {
                    encodedStart = candidateStart;
                    encodedEnd = candidateEnd;
                }
                else
                {
                    encodedStart = Math.Min(encodedStart, candidateStart);
                    encodedEnd = Math.Max(encodedEnd, candidateEnd);
                }
            }

            // Gitleaks treats a range that touches no segment as already original.
            if (encodedEnd == 0)
            {
                return;
            }

            start = encodedStart;
            end = encodedEnd;
            segments = segments[0].Predecessors;
        }
    }

    /// <summary>
    /// Returns the Gitleaks <c>decoded:</c> and <c>decode-depth:</c> tags for the segments a match touches.
    /// </summary>
    internal static List<string> CreateTags(List<DecodedSegment> segments)
    {
        DecodedEncoding encodings = DecodedEncoding.None;
        foreach (DecodedSegment segment in segments)
        {
            encodings |= segment.Encodings;
        }

        var tags = new List<string>(5);
        if ((encodings & DecodedEncoding.Percent) != 0)
        {
            tags.Add("decoded:percent");
        }

        if ((encodings & DecodedEncoding.Unicode) != 0)
        {
            tags.Add("decoded:unicode");
        }

        if ((encodings & DecodedEncoding.Hex) != 0)
        {
            tags.Add("decoded:hex");
        }

        if ((encodings & DecodedEncoding.Base64) != 0)
        {
            tags.Add("decoded:base64");
        }

        tags.Add($"decode-depth:{segments[0].Depth}");
        return tags;
    }

    /// <summary>
    /// Finds the text Gitleaks checks with line allowlists for a decoded match: from the line feed before the decoded
    /// values the match touches through the end of the line they end on (<c>detect/codec/segment.go</c>
    /// <c>CurrentLine</c>).
    /// </summary>
    internal static void FindCurrentLine(
        List<DecodedSegment> segments,
        ReadOnlySpan<byte> text,
        out int lineStart,
        out int lineEnd)
    {
        int decodedStart = segments[0].DecodedStart;
        int decodedEnd = segments[0].DecodedEnd;
        for (int i = 1; i < segments.Count; i++)
        {
            decodedStart = Math.Min(decodedStart, segments[i].DecodedStart);
            decodedEnd = Math.Max(decodedEnd, segments[i].DecodedEnd);
        }

        lineStart = 0;
        for (int i = decodedStart; i > -1; i--)
        {
            if (text[i] == (byte)'\n')
            {
                lineStart = i;
                break;
            }
        }

        lineEnd = text.Length;
        for (int i = decodedEnd; i < text.Length; i++)
        {
            if (text[i] == (byte)'\n')
            {
                lineEnd = i;
                break;
            }
        }
    }

    private static DecodedInput? Decode(DecodedInput input, List<GitleaksEncodingCandidate> candidates, GitleaksLog? log)
    {
        IReadOnlyList<DecodedSegment> predecessors = input.Segments;
        int depth = predecessors.Count == 0 ? 1 : predecessors[0].Depth + 1;
        byte[] bytes = input.Bytes;
        List<byte>? output = null;
        List<DecodedSourceMapSegment>? sourceMap = null;
        List<DecodedSegment>? segments = null;
        int position = 0;
        foreach (GitleaksEncodingCandidate candidate in candidates)
        {
            byte[]? decoded = DecodeValue(candidate.Encoding, bytes.AsSpan(candidate.Start, candidate.End - candidate.Start));
            if (decoded is null)
            {
                continue;
            }

            output ??= new List<byte>(bytes.Length);
            sourceMap ??= new List<DecodedSourceMapSegment>(candidates.Count * 2 + 1);
            segments ??= new List<DecodedSegment>(candidates.Count);
            input.CopyRange(position, candidate.Start, output, sourceMap);
            if (!input.TryMapRange(candidate.Start, candidate.End, out int sourceStart, out int sourceEnd))
            {
                throw new InvalidOperationException("Decoded input source mapping is incomplete.");
            }

            int originalStart = candidate.Start;
            int originalEnd = candidate.End;
            MapToOriginal(predecessors, ref originalStart, ref originalEnd);

            DecodedEncoding encodings = candidate.Encoding;
            IReadOnlyList<string> inheritedDecodePath = [];
            for (int i = DecodedSegment.FindFirstTouching(predecessors, candidate.Start);
                i < predecessors.Count && predecessors[i].DecodedStart <= candidate.End;
                i++)
            {
                DecodedSegment predecessor = predecessors[i];
                if (predecessor.TouchesDecoded(candidate.Start, candidate.End))
                {
                    encodings |= predecessor.Encodings;
                }

                if (inheritedDecodePath.Count == 0 && predecessor.OverlapsDecoded(candidate.Start, candidate.End))
                {
                    inheritedDecodePath = predecessor.DecodePath;
                }
            }

            int decodedStart = output.Count;
            output.AddRange(decoded);
            DecodedInput.AppendSegment(sourceMap, new DecodedSourceMapSegment(
                decodedStart,
                output.Count,
                sourceStart,
                sourceEnd,
                isLinear: false));
            segments.Add(new DecodedSegment(
                decodedStart,
                output.Count,
                originalStart,
                originalEnd,
                encodings,
                depth,
                SecretDecoder.CreateDecodePath(inheritedDecodePath, candidate.Encoding),
                candidate.Start,
                candidate.End,
                predecessors));
            if (log is { IsDebugEnabled: true })
            {
                WriteSegmentFound(log, candidate, originalStart, originalEnd, bytes.AsSpan(candidate.Start, candidate.End - candidate.Start), decoded);
            }

            position = candidate.End;
        }

        if (output is null || sourceMap is null || segments is null)
        {
            return null;
        }

        input.CopyRange(position, bytes.Length, output, sourceMap);
        return new DecodedInput([.. output], sourceMap, segments, isGitleaksDecoding: true);
    }

    private static string QuoteScannedText(GitleaksLog log, ReadOnlySpan<byte> value)
    {
        return log.SecretRedactor is null
            ? GitleaksText.Decode(GoStrconv.Quote(value))
            : GitleaksText.Decode(GoStrconv.Quote(GitleaksText.GetBytes(log.Secret(GitleaksText.Decode(value)))));
    }

    /// <summary>
    /// Writes Gitleaks' debug line for a decoded value (detect/codec/decoder.go findEncodedSegments).
    /// </summary>
    private static void WriteSegmentFound(
        GitleaksLog log,
        GitleaksEncodingCandidate candidate,
        int originalStart,
        int originalEnd,
        ReadOnlySpan<byte> encodedValue,
        byte[] decodedValue)
    {
        string kind = candidate.Encoding switch
        {
            DecodedEncoding.Percent => "percent",
            DecodedEncoding.Unicode => "unicode",
            DecodedEncoding.Hex => "hex",
            DecodedEncoding.Base64 => "base64",
            _ => string.Empty,
        };
        log.Debug(
            string.Concat(
                "segment found: original=[",
                originalStart.ToString(CultureInfo.InvariantCulture),
                ",",
                originalEnd.ToString(CultureInfo.InvariantCulture),
                "] pos=[",
                candidate.Start.ToString(CultureInfo.InvariantCulture),
                ",",
                candidate.End.ToString(CultureInfo.InvariantCulture),
                "]: ",
                QuoteScannedText(log, encodedValue),
                " -> ",
                QuoteScannedText(log, decodedValue)),
            ("decoder", kind));
    }

    private static List<GitleaksEncodingCandidate> FindCandidates(ReadOnlySpan<byte> data)
    {
        var candidates = new List<GitleaksEncodingCandidate>();
        int position = 0;
        while (position < data.Length)
        {
            if (TryMatchCandidate(data, position, out GitleaksEncodingCandidate candidate))
            {
                candidates.Add(candidate);
                position = candidate.End;
            }
            else
            {
                position++;
            }
        }

        if (candidates.Count < 2)
        {
            return candidates;
        }

        // A candidate that touches a neighbor of higher precedence waits for the next pass. Neighbors are compared
        // before filtering, so a dropped candidate still holds back its other neighbor.
        var filtered = new List<GitleaksEncodingCandidate>(candidates.Count);
        for (int i = 0; i < candidates.Count; i++)
        {
            GitleaksEncodingCandidate candidate = candidates[i];
            if (i > 0
                && candidate.Touches(candidates[i - 1])
                && candidates[i - 1].Precedence > candidate.Precedence)
            {
                continue;
            }

            if (i + 1 < candidates.Count
                && candidate.Touches(candidates[i + 1])
                && candidates[i + 1].Precedence > candidate.Precedence)
            {
                continue;
            }

            filtered.Add(candidate);
        }

        return filtered;
    }

    private static bool TryMatchCandidate(ReadOnlySpan<byte> data, int start, out GitleaksEncodingCandidate candidate)
    {
        // The alternatives are tried in Gitleaks' order at the leftmost position where any of them matches.
        byte value = data[start];
        int end;
        if (value == (byte)'%' && TryMatchPercent(data, start, out end))
        {
            candidate = new GitleaksEncodingCandidate(start, end, DecodedEncoding.Percent);
            return true;
        }

        if ((value == (byte)'U' && TryMatchUnicodeCodePoints(data, start, out end))
            || (value == (byte)'\\' && TryMatchUnicodeEscapes(data, start, out end)))
        {
            candidate = new GitleaksEncodingCandidate(start, end, DecodedEncoding.Unicode);
            return true;
        }

        if (IsHex(value))
        {
            end = start;
            while (end < data.Length && IsHex(data[end]))
            {
                end++;
            }

            if (end - start >= MinimumHexLength)
            {
                candidate = new GitleaksEncodingCandidate(start, end, DecodedEncoding.Hex);
                return true;
            }
        }

        if (IsBase64Candidate(value))
        {
            end = start;
            while (end < data.Length && IsBase64Candidate(data[end]))
            {
                end++;
            }

            if (end - start >= MinimumBase64Length)
            {
                for (int padding = 0; padding < 2 && end < data.Length && data[end] == (byte)'='; padding++)
                {
                    end++;
                }

                candidate = new GitleaksEncodingCandidate(start, end, DecodedEncoding.Base64);
                return true;
            }
        }

        candidate = default;
        return false;
    }

    private static bool TryMatchPercent(ReadOnlySpan<byte> data, int start, out int end)
    {
        // %[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})? reaches the last escape on the same line.
        if (!IsPercentEscape(data, start))
        {
            end = 0;
            return false;
        }

        end = start + 3;
        for (int position = start + 3; position < data.Length && data[position] != (byte)'\n'; position++)
        {
            if (IsPercentEscape(data, position))
            {
                end = position + 3;
            }
        }

        return true;
    }

    private static bool IsPercentEscape(ReadOnlySpan<byte> data, int position)
    {
        return data[position] == (byte)'%'
            && position + 2 < data.Length
            && IsHex(data[position + 1])
            && IsHex(data[position + 2]);
    }

    private static bool TryMatchUnicodeCodePoints(ReadOnlySpan<byte> data, int start, out int end)
    {
        // (?:U\+[a-fA-F0-9]{4}(?:\s|$))+
        end = start;
        while (end + 6 <= data.Length
            && data[end] == (byte)'U'
            && data[end + 1] == (byte)'+'
            && IsHex4(data, end + 2))
        {
            if (end + 6 == data.Length)
            {
                end += 6;
                break;
            }

            if (!IsGoRegexSpace(data[end + 6]))
            {
                break;
            }

            end += 7;
        }

        return end != start;
    }

    private static bool TryMatchUnicodeEscapes(ReadOnlySpan<byte> data, int start, out int end)
    {
        // (?i)(?:\\{1,2}u[a-fA-F0-9]{4})+
        end = start;
        while (TryReadUnicodeEscape(data, end, out int escapeEnd, out _))
        {
            end = escapeEnd;
        }

        return end != start;
    }

    private static bool TryReadUnicodeEscape(ReadOnlySpan<byte> data, int start, out int end, out int codePoint)
    {
        end = 0;
        codePoint = 0;
        if (start >= data.Length || data[start] != (byte)'\\')
        {
            return false;
        }

        // \\{1,2} prefers two backslashes; with two, the letter must follow them, and with one, it must follow the
        // first, which a second backslash is not.
        int letter = start + 1 < data.Length && data[start + 1] == (byte)'\\' ? start + 2 : start + 1;
        if (letter >= data.Length
            || data[letter] is not ((byte)'u' or (byte)'U')
            || !IsHex4(data, letter + 1))
        {
            return false;
        }

        codePoint = ReadHex4(data, letter + 1);
        end = letter + 5;
        return true;
    }

    private static byte[]? DecodeValue(DecodedEncoding encoding, ReadOnlySpan<byte> value)
    {
        return encoding switch
        {
            DecodedEncoding.Percent => DecodePercent(value),
            DecodedEncoding.Unicode => DecodeUnicode(value),
            DecodedEncoding.Hex => DecodeHex(value),
            _ => DecodeBase64(value),
        };
    }

    private static byte[]? DecodePercent(ReadOnlySpan<byte> value)
    {
        byte[] decoded = new byte[value.Length];
        int written = 0;
        int position = 0;
        while (position < value.Length)
        {
            if (value[position] == (byte)'%'
                && position + 2 < value.Length
                && IsHex(value[position + 1])
                && IsHex(value[position + 2]))
            {
                byte escaped = (byte)((FromHex(value[position + 1]) << 4) | FromHex(value[position + 2]));
                if (!IsPrintableAscii(escaped))
                {
                    return null;
                }

                decoded[written++] = escaped;
                position += 3;
                continue;
            }

            decoded[written++] = value[position++];
        }

        return decoded.AsSpan(0, written).ToArray();
    }

    private static byte[] DecodeUnicode(ReadOnlySpan<byte> value)
    {
        // Gitleaks converts each code point with Go's string conversion, which writes U+FFFD for a surrogate.
        var decoded = new List<byte>(value.Length);
        Span<byte> utf8 = stackalloc byte[4];
        int position = 0;
        while (position < value.Length)
        {
            int codePoint;
            if (value[position] == (byte)'U')
            {
                codePoint = ReadHex4(value, position + 2);
                position += 6;
                while (position < value.Length && IsGoRegexSpace(value[position]))
                {
                    position++;
                }
            }
            else
            {
                TryReadUnicodeEscape(value, position, out int escapeEnd, out codePoint);
                position = escapeEnd;
            }

            Rune rune = Rune.IsValid(codePoint) ? new Rune(codePoint) : Rune.ReplacementChar;
            int length = rune.EncodeToUtf8(utf8);
            for (int i = 0; i < length; i++)
            {
                decoded.Add(utf8[i]);
            }
        }

        return [.. decoded];
    }

    private static byte[]? DecodeHex(ReadOnlySpan<byte> value)
    {
        if (value.Length % 2 != 0 || !ContainsDigit(value))
        {
            return null;
        }

        byte[] decoded = new byte[value.Length / 2];
        for (int i = 0; i < decoded.Length; i++)
        {
            byte decodedByte = (byte)((FromHex(value[i * 2]) << 4) | FromHex(value[i * 2 + 1]));
            if (!IsPrintableAscii(decodedByte))
            {
                return null;
            }

            decoded[i] = decodedByte;
        }

        return decoded;
    }

    private static byte[]? DecodeBase64(ReadOnlySpan<byte> value)
    {
        bool hasLikelyBase64Byte = false;
        foreach (byte character in value)
        {
            hasLikelyBase64Byte |= character is >= (byte)'0' and <= (byte)'9'
                or (byte)'+'
                or (byte)'/'
                or (byte)'-'
                or (byte)'_';
        }

        if (!hasLikelyBase64Byte)
        {
            return null;
        }

        // Go's StdEncoding first, then RawURLEncoding; neither checks the unused bits of the last character.
        if (TryDecodeBase64(value, urlSafe: false, out byte[]? decoded) && IsPrintableAscii(decoded))
        {
            return decoded;
        }

        return TryDecodeBase64(value, urlSafe: true, out decoded) && IsPrintableAscii(decoded) ? decoded : null;
    }

    private static bool TryDecodeBase64(ReadOnlySpan<byte> value, bool urlSafe, out byte[] decoded)
    {
        decoded = [];
        int dataLength = value.Length;
        if (urlSafe)
        {
            // Unpadded: a lone final character cannot carry a byte.
            if (dataLength % 4 == 1)
            {
                return false;
            }
        }
        else
        {
            // Padded: complete four-character groups, with at most two trailing pad characters.
            if (dataLength % 4 != 0)
            {
                return false;
            }

            for (int padding = 0; padding < 2 && dataLength > 0 && value[dataLength - 1] == (byte)'='; padding++)
            {
                dataLength--;
            }
        }

        byte[] output = new byte[dataLength * 3 / 4];
        int written = 0;
        int accumulator = 0;
        int bits = 0;
        for (int i = 0; i < dataLength; i++)
        {
            byte sextet = FromBase64(value[i], urlSafe);
            if (sextet == NoBase64Value)
            {
                return false;
            }

            accumulator = (accumulator << 6) | sextet;
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                output[written++] = (byte)(accumulator >> bits);
                accumulator &= (1 << bits) - 1;
            }
        }

        decoded = written == output.Length ? output : output.AsSpan(0, written).ToArray();
        return true;
    }

    private static byte FromBase64(byte value, bool urlSafe)
    {
        return value switch
        {
            >= (byte)'A' and <= (byte)'Z' => (byte)(value - (byte)'A'),
            >= (byte)'a' and <= (byte)'z' => (byte)(value - (byte)'a' + 26),
            >= (byte)'0' and <= (byte)'9' => (byte)(value - (byte)'0' + 52),
            (byte)'+' when !urlSafe => 62,
            (byte)'/' when !urlSafe => 63,
            (byte)'-' when urlSafe => 62,
            (byte)'_' when urlSafe => 63,
            _ => NoBase64Value,
        };
    }

    private static bool IsPrintableAscii(ReadOnlySpan<byte> value)
    {
        foreach (byte character in value)
        {
            if (!IsPrintableAscii(character))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsPrintableAscii(byte value)
    {
        // Gitleaks accepts bytes after backspace and before delete, so tab, line feed, and carriage return count.
        return value is > 0x08 and < 0x7f;
    }

    private static bool ContainsDigit(ReadOnlySpan<byte> value)
    {
        foreach (byte character in value)
        {
            if (character is >= (byte)'0' and <= (byte)'9')
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsHex4(ReadOnlySpan<byte> data, int start)
    {
        return start + 4 <= data.Length
            && IsHex(data[start])
            && IsHex(data[start + 1])
            && IsHex(data[start + 2])
            && IsHex(data[start + 3]);
    }

    private static int ReadHex4(ReadOnlySpan<byte> data, int start)
    {
        return (FromHex(data[start]) << 12)
            | (FromHex(data[start + 1]) << 8)
            | (FromHex(data[start + 2]) << 4)
            | FromHex(data[start + 3]);
    }

    private static int FromHex(byte value)
    {
        return value switch
        {
            >= (byte)'0' and <= (byte)'9' => value - (byte)'0',
            >= (byte)'A' and <= (byte)'F' => value - (byte)'A' + 10,
            >= (byte)'a' and <= (byte)'f' => value - (byte)'a' + 10,
            _ => -1,
        };
    }

    private static bool IsHex(byte value)
    {
        return FromHex(value) >= 0;
    }

    private static bool IsBase64Candidate(byte value)
    {
        // [\w\/+-]
        return value is >= (byte)'A' and <= (byte)'Z'
            or >= (byte)'a' and <= (byte)'z'
            or >= (byte)'0' and <= (byte)'9'
            or (byte)'_'
            or (byte)'/'
            or (byte)'+'
            or (byte)'-';
    }

    private static bool IsGoRegexSpace(byte value)
    {
        // RE2's \s is [\t\n\f\r ]; it does not include vertical tab.
        return value is (byte)'\t' or (byte)'\n' or 0x0c or (byte)'\r' or (byte)' ';
    }
}
