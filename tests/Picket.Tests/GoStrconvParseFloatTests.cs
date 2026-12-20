using Picket.Engine;

namespace Picket.Tests;

/// <summary>
/// Tests <see cref="GoStrconv.TryParseFloat" /> on mantissas too long for Go's fast paths, against values captured
/// from Go 1.24 <c>strconv.ParseFloat</c>.
/// </summary>
/// <remarks>
/// Go's slow path keeps 800 digits and takes the decimal point position from the digits it kept, so some inputs with
/// more than 800 integer digits parse to a different value than exact rounding gives.
/// </remarks>
[TestClass]
public sealed class GoStrconvParseFloatTests
{
    /// <summary>
    /// Verifies the 64-bit and 32-bit parses and their range errors.
    /// </summary>
    /// <param name="prefix">The text before the repeated digits.</param>
    /// <param name="digit">The repeated digit.</param>
    /// <param name="count">The number of repeated digits.</param>
    /// <param name="suffix">The text after the repeated digits.</param>
    /// <param name="expectedBits">The bits of the Go <c>float64</c>.</param>
    /// <param name="expectedRangeError">Whether the 64-bit parse reports a range error.</param>
    /// <param name="expectedSingleBits">The bits of the Go <c>float32</c>.</param>
    /// <param name="expectedSingleRangeError">Whether the 32-bit parse reports a range error.</param>
    [TestMethod]
    [DataRow("", '9', 801, "e-800", 0x3FF0000000000000UL, false, 0x3F800000U, false)]
    [DataRow("", '9', 800, "e-800", 0x3FF0000000000000UL, false, 0x3F800000U, false)]
    [DataRow("", '9', 801, "5e-801", 0x3FB999999999999AUL, false, 0x3DCCCCCDU, false)]
    [DataRow("-1", '0', 800, "e-798", 0xC024000000000000UL, false, 0xC1200000U, false)]
    [DataRow("1", '0', 1199, "e-1199", 0x0000000000000000UL, false, 0x00000000U, false)]
    [DataRow("1", '0', 1199, "1e-1199", 0x0000000000000000UL, false, 0x00000000U, false)]
    [DataRow("-1", '0', 1199, "e-1199", 0x8000000000000000UL, false, 0x80000000U, false)]
    [DataRow("1", '0', 900, "", 0x7FF0000000000000UL, true, 0x7F800000U, true)]
    [DataRow("0.", '0', 700, "1e700", 0x3FB999999999999AUL, false, 0x3DCCCCCDU, false)]
    [DataRow("1", '0', 30, "1e-30", 0x4024000000000000UL, false, 0x41200000U, false)]
    [DataRow("9007199254740993", '0', 20, "e-20", 0x4340000000000000UL, false, 0x5A000000U, false)]
    [DataRow("1.", '0', 820, "1", 0x3FF0000000000000UL, false, 0x3F800000U, false)]
    [DataRow("", '1', 801, "e-790", 0x4204B230CE38E38EUL, false, 0x50259186U, false)]
    [DataRow("2.4703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125", '0', 0, "e-324", 0x0000000000000000UL, false, 0x00000000U, false)]
    [DataRow("2.4703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125", '0', 200, "1e-324", 0x0000000000000001UL, false, 0x00000000U, false)]
    public void LongMantissasMatchGo(string prefix, char digit, int count, string suffix, ulong expectedBits, bool expectedRangeError, uint expectedSingleBits, bool expectedSingleRangeError)
    {
        byte[] input = GoJsonTestFormatter.Bytes(prefix + new string(digit, count) + suffix);

        bool parsed = GoStrconv.TryParseFloat(input, 64, out double value, out GoNumError? error);
        bool parsedSingle = GoStrconv.TryParseFloat(input, 32, out double single, out GoNumError? singleError);

        Assert.AreEqual(!expectedRangeError, parsed, error?.Message);
        Assert.AreEqual(expectedBits, BitConverter.DoubleToUInt64Bits(value));
        Assert.AreEqual(!expectedSingleRangeError, parsedSingle, singleError?.Message);
        Assert.AreEqual(expectedSingleBits, BitConverter.SingleToUInt32Bits((float)single));
    }
}
