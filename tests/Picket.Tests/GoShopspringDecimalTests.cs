using Picket.Report;
using System.Globalization;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GoShopspringDecimal" /> with expectations captured from
/// <c>github.com/shopspring/decimal</c> v1.4.0 under Go 1.24.11, as Sprig's <c>addf</c>, <c>subf</c>, <c>mulf</c>,
/// and <c>divf</c> use it.
/// </summary>
[TestClass]
public sealed class GoShopspringDecimalTests
{
    private static readonly (double Value, string Coefficient, int Exponent, ulong Bits, bool Exact)[] s_fromFloatCases =
    [
        (0d, "0", 0, 0x0000000000000000UL, true),
        (-0d, "0", 0, 0x0000000000000000UL, true),
        (1d, "1", 0, 0x3FF0000000000000UL, true),
        (-1d, "-1", 0, 0xBFF0000000000000UL, true),
        (0.1d, "1", -1, 0x3FB999999999999AUL, false),
        (0.2d, "2", -1, 0x3FC999999999999AUL, false),
        (0.3d, "3", -1, 0x3FD3333333333333UL, false),
        (0.3333333333333333d, "3333333333333333", -16, 0x3FD5555555555555UL, false),
        (0.6666666666666666d, "6666666666666666", -16, 0x3FE5555555555555UL, false),
        (1e+308d, "1", 308, 0x7FE1CCF385EBC8A0UL, false),
        (1.7976931348623157e+308d, "17976931348623157", 292, 0x7FEFFFFFFFFFFFFFUL, false),
        (-1.7976931348623157e+308d, "-17976931348623157", 292, 0xFFEFFFFFFFFFFFFFUL, false),
        (5e-324d, "5", -324, 0x0000000000000001UL, false),
        (-5e-324d, "-5", -324, 0x8000000000000001UL, false),
        (2.2250738585072014e-308d, "22250738585072014", -324, 0x0010000000000000UL, false),
        (2.225073858507201e-308d, "2225073858507201", -323, 0x000FFFFFFFFFFFFFUL, false),
        (1e+22d, "1", 22, 0x4480F0CF064DD592UL, true),
        (1e+23d, "1", 23, 0x44B52D02C7E14AF6UL, false),
        (1.2345678901234568e+17d, "12345678901234568", 1, 0x437B69B4BA630F35UL, true),
        (9.007199254740992e+15d, "9007199254740992", 0, 0x4340000000000000UL, true),
        (1e-07d, "1", -7, 0x3E7AD7F29ABCAF48UL, false),
        (1e+21d, "1", 21, 0x444B1AE4D6E2EF50UL, true),
        (4.35d, "435", -2, 0x4011666666666666UL, false),
        (1.005d, "1005", -3, 0x3FF0147AE147AE14UL, false),
        (0.3d, "3", -1, 0x3FD3333333333333UL, false),
        (100d, "1", 2, 0x4059000000000000UL, true),
        (12345.6789d, "123456789", -4, 0x40C81CD6E631F8A1UL, false),
        (1e+16d, "1", 16, 0x4341C37937E08000UL, true),
        (1.5e-323d, "15", -324, 0x0000000000000003UL, false),
        (1.5d, "15", -1, 0x3FF8000000000000UL, true),
        (-2.5d, "-25", -1, 0xC004000000000000UL, true),
        (9.223372036854776e+18d, "9223372036854776", 3, 0x43E0000000000000UL, false),
        (5e-310d, "5", -310, 0x00005C0AB9347ED7UL, false),
        (1e-320d, "1", -320, 0x00000000000007E8UL, false),
    ];

    private static readonly (string Operation, double[] Values, string Coefficient, int Exponent, ulong Bits, bool Exact)[] s_operationCases =
    [
        ("add", [1d, 2d], "3", 0, 0x4008000000000000UL, true),
        ("sub", [1d, 2d], "-1", 0, 0xBFF0000000000000UL, true),
        ("mul", [1d, 2d], "2", 0, 0x4000000000000000UL, true),
        ("div", [1d, 2d], "5000000000000000", -16, 0x3FE0000000000000UL, true),
        ("add", [0.1d, 0.2d], "3", -1, 0x3FD3333333333333UL, false),
        ("sub", [0.1d, 0.2d], "-1", -1, 0xBFB999999999999AUL, false),
        ("mul", [0.1d, 0.2d], "2", -2, 0x3F947AE147AE147BUL, false),
        ("div", [0.1d, 0.2d], "5000000000000000", -16, 0x3FE0000000000000UL, true),
        ("add", [0.3d, 0.1d], "4", -1, 0x3FD999999999999AUL, false),
        ("sub", [0.3d, 0.1d], "2", -1, 0x3FC999999999999AUL, false),
        ("mul", [0.3d, 0.1d], "3", -2, 0x3F9EB851EB851EB8UL, false),
        ("div", [0.3d, 0.1d], "30000000000000000", -16, 0x4008000000000000UL, true),
        ("add", [1.1d, 1.1d], "22", -1, 0x400199999999999AUL, false),
        ("sub", [1.1d, 1.1d], "0", -1, 0x0000000000000000UL, true),
        ("mul", [1.1d, 1.1d], "121", -2, 0x3FF35C28F5C28F5CUL, false),
        ("div", [1.1d, 1.1d], "10000000000000000", -16, 0x3FF0000000000000UL, true),
        ("add", [1d, 3d], "4", 0, 0x4010000000000000UL, true),
        ("sub", [1d, 3d], "-2", 0, 0xC000000000000000UL, true),
        ("mul", [1d, 3d], "3", 0, 0x4008000000000000UL, true),
        ("div", [1d, 3d], "3333333333333333", -16, 0x3FD5555555555555UL, false),
        ("add", [2d, 3d], "5", 0, 0x4014000000000000UL, true),
        ("sub", [2d, 3d], "-1", 0, 0xBFF0000000000000UL, true),
        ("mul", [2d, 3d], "6", 0, 0x4018000000000000UL, true),
        ("div", [2d, 3d], "6666666666666667", -16, 0x3FE5555555555556UL, false),
        ("add", [-2d, 3d], "1", 0, 0x3FF0000000000000UL, true),
        ("sub", [-2d, 3d], "-5", 0, 0xC014000000000000UL, true),
        ("mul", [-2d, 3d], "-6", 0, 0xC018000000000000UL, true),
        ("div", [-2d, 3d], "-6666666666666667", -16, 0xBFE5555555555556UL, false),
        ("add", [1d, -3d], "-2", 0, 0xC000000000000000UL, true),
        ("sub", [1d, -3d], "4", 0, 0x4010000000000000UL, true),
        ("mul", [1d, -3d], "-3", 0, 0xC008000000000000UL, true),
        ("div", [1d, -3d], "-3333333333333333", -16, 0xBFD5555555555555UL, false),
        ("add", [-1d, -3d], "-4", 0, 0xC010000000000000UL, true),
        ("sub", [-1d, -3d], "2", 0, 0x4000000000000000UL, true),
        ("mul", [-1d, -3d], "3", 0, 0x4008000000000000UL, true),
        ("div", [-1d, -3d], "3333333333333333", -16, 0x3FD5555555555555UL, false),
        ("add", [1d, 7d], "8", 0, 0x4020000000000000UL, true),
        ("sub", [1d, 7d], "-6", 0, 0xC018000000000000UL, true),
        ("mul", [1d, 7d], "7", 0, 0x401C000000000000UL, true),
        ("div", [1d, 7d], "1428571428571429", -16, 0x3FC2492492492494UL, false),
        ("add", [7d, 2d], "9", 0, 0x4022000000000000UL, true),
        ("sub", [7d, 2d], "5", 0, 0x4014000000000000UL, true),
        ("mul", [7d, 2d], "14", 0, 0x402C000000000000UL, true),
        ("div", [7d, 2d], "35000000000000000", -16, 0x400C000000000000UL, true),
        ("add", [-7d, 2d], "-5", 0, 0xC014000000000000UL, true),
        ("sub", [-7d, 2d], "-9", 0, 0xC022000000000000UL, true),
        ("mul", [-7d, 2d], "-14", 0, 0xC02C000000000000UL, true),
        ("div", [-7d, 2d], "-35000000000000000", -16, 0xC00C000000000000UL, true),
        ("add", [0d, 5d], "5", 0, 0x4014000000000000UL, true),
        ("sub", [0d, 5d], "-5", 0, 0xC014000000000000UL, true),
        ("mul", [0d, 5d], "0", 0, 0x0000000000000000UL, true),
        ("div", [0d, 5d], "0", -16, 0x0000000000000000UL, true),
        ("add", [-0d, 5d], "5", 0, 0x4014000000000000UL, true),
        ("sub", [-0d, 5d], "-5", 0, 0xC014000000000000UL, true),
        ("mul", [-0d, 5d], "0", 0, 0x0000000000000000UL, true),
        ("div", [-0d, 5d], "0", -16, 0x0000000000000000UL, true),
        ("add", [5e-17d, 1d], "100000000000000005", -17, 0x3FF0000000000000UL, false),
        ("sub", [5e-17d, 1d], "-99999999999999995", -17, 0xBFF0000000000000UL, false),
        ("mul", [5e-17d, 1d], "5", -17, 0x3C8CD2B297D889BCUL, false),
        ("div", [5e-17d, 1d], "1", -16, 0x3C9CD2B297D889BCUL, false),
        ("add", [-5e-17d, 1d], "99999999999999995", -17, 0x3FF0000000000000UL, false),
        ("sub", [-5e-17d, 1d], "-100000000000000005", -17, 0xBFF0000000000000UL, false),
        ("mul", [-5e-17d, 1d], "-5", -17, 0xBC8CD2B297D889BCUL, false),
        ("div", [-5e-17d, 1d], "-1", -16, 0xBC9CD2B297D889BCUL, false),
        ("add", [1.5e-16d, 1d], "100000000000000015", -17, 0x3FF0000000000001UL, false),
        ("sub", [1.5e-16d, 1d], "-99999999999999985", -17, 0xBFEFFFFFFFFFFFFFUL, false),
        ("mul", [1.5e-16d, 1d], "15", -17, 0x3CA59E05F1E2674DUL, false),
        ("div", [1.5e-16d, 1d], "2", -16, 0x3CACD2B297D889BCUL, false),
        ("add", [2.5e-16d, 1d], "100000000000000025", -17, 0x3FF0000000000001UL, false),
        ("sub", [2.5e-16d, 1d], "-99999999999999975", -17, 0xBFEFFFFFFFFFFFFEUL, false),
        ("mul", [2.5e-16d, 1d], "25", -17, 0x3CB203AF9EE75616UL, false),
        ("div", [2.5e-16d, 1d], "3", -16, 0x3CB59E05F1E2674DUL, false),
        ("add", [-2.5e-16d, 1d], "99999999999999975", -17, 0x3FEFFFFFFFFFFFFEUL, false),
        ("sub", [-2.5e-16d, 1d], "-100000000000000025", -17, 0xBFF0000000000001UL, false),
        ("mul", [-2.5e-16d, 1d], "-25", -17, 0xBCB203AF9EE75616UL, false),
        ("div", [-2.5e-16d, 1d], "-3", -16, 0xBCB59E05F1E2674DUL, false),
        ("add", [3e-16d, 2d], "20000000000000003", -16, 0x4000000000000001UL, false),
        ("sub", [3e-16d, 2d], "-19999999999999997", -16, 0xBFFFFFFFFFFFFFFFUL, false),
        ("mul", [3e-16d, 2d], "6", -16, 0x3CC59E05F1E2674DUL, false),
        ("div", [3e-16d, 2d], "2", -16, 0x3CACD2B297D889BCUL, false),
        ("add", [-3e-16d, 2d], "19999999999999997", -16, 0x3FFFFFFFFFFFFFFFUL, false),
        ("sub", [-3e-16d, 2d], "-20000000000000003", -16, 0xC000000000000001UL, false),
        ("mul", [-3e-16d, 2d], "-6", -16, 0xBCC59E05F1E2674DUL, false),
        ("div", [-3e-16d, 2d], "-2", -16, 0xBCACD2B297D889BCUL, false),
        ("add", [1e-300d, 1e+300d], "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", -300, 0x7E37E43C8800759CUL, false),
        ("sub", [1e-300d, 1e+300d], "-999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999", -300, 0xFE37E43C8800759CUL, false),
        ("mul", [1e-300d, 1e+300d], "1", 0, 0x3FF0000000000000UL, true),
        ("div", [1e-300d, 1e+300d], "0", -16, 0x0000000000000000UL, true),
        ("add", [1e+300d, 1e-300d], "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", -300, 0x7E37E43C8800759CUL, false),
        ("sub", [1e+300d, 1e-300d], "999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999", -300, 0x7E37E43C8800759CUL, false),
        ("mul", [1e+300d, 1e-300d], "1", 0, 0x3FF0000000000000UL, true),
        ("div", [1e+300d, 1e-300d], "10000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", -16, 0x7FF0000000000000UL, false),
        ("add", [1.7976931348623157e+308d, 0.1d], "1797693134862315700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", -1, 0x7FEFFFFFFFFFFFFFUL, false),
        ("sub", [1.7976931348623157e+308d, 0.1d], "1797693134862315699999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999", -1, 0x7FEFFFFFFFFFFFFFUL, false),
        ("mul", [1.7976931348623157e+308d, 0.1d], "17976931348623157", 291, 0x7FB9999999999999UL, false),
        ("div", [1.7976931348623157e+308d, 0.1d], "17976931348623157000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", -16, 0x7FF0000000000000UL, false),
        ("add", [1.7976931348623157e+308d, 1.7976931348623157e+308d], "35953862697246314", 292, 0x7FF0000000000000UL, false),
        ("sub", [1.7976931348623157e+308d, 1.7976931348623157e+308d], "0", 292, 0x0000000000000000UL, true),
        ("mul", [1.7976931348623157e+308d, 1.7976931348623157e+308d], "323170060713109998320439596646649", 584, 0x7FF0000000000000UL, false),
        ("div", [1.7976931348623157e+308d, 1.7976931348623157e+308d], "10000000000000000", -16, 0x3FF0000000000000UL, true),
        ("add", [1.7976931348623157e+308d, -1.7976931348623157e+308d], "0", 292, 0x0000000000000000UL, true),
        ("sub", [1.7976931348623157e+308d, -1.7976931348623157e+308d], "35953862697246314", 292, 0x7FF0000000000000UL, false),
        ("mul", [1.7976931348623157e+308d, -1.7976931348623157e+308d], "-323170060713109998320439596646649", 584, 0xFFF0000000000000UL, false),
        ("div", [1.7976931348623157e+308d, -1.7976931348623157e+308d], "-10000000000000000", -16, 0xBFF0000000000000UL, true),
        ("add", [5e-324d, 5e-324d], "10", -324, 0x0000000000000002UL, false),
        ("sub", [5e-324d, 5e-324d], "0", -324, 0x0000000000000000UL, true),
        ("mul", [5e-324d, 5e-324d], "25", -648, 0x0000000000000000UL, false),
        ("div", [5e-324d, 5e-324d], "10000000000000000", -16, 0x3FF0000000000000UL, true),
        ("add", [-5e-324d, 5e-324d], "0", -324, 0x0000000000000000UL, true),
        ("sub", [-5e-324d, 5e-324d], "-10", -324, 0x8000000000000002UL, false),
        ("mul", [-5e-324d, 5e-324d], "-25", -648, 0x8000000000000000UL, false),
        ("div", [-5e-324d, 5e-324d], "-10000000000000000", -16, 0xBFF0000000000000UL, true),
        ("add", [5e-324d, 0.5d], "500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005", -324, 0x3FE0000000000000UL, false),
        ("sub", [5e-324d, 0.5d], "-499999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999995", -324, 0xBFE0000000000000UL, false),
        ("mul", [5e-324d, 0.5d], "25", -325, 0x0000000000000001UL, false),
        ("div", [5e-324d, 0.5d], "0", -16, 0x0000000000000000UL, true),
        ("add", [5e-324d, -0.5d], "-499999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999995", -324, 0xBFE0000000000000UL, false),
        ("sub", [5e-324d, -0.5d], "500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005", -324, 0x3FE0000000000000UL, false),
        ("mul", [5e-324d, -0.5d], "-25", -325, 0x8000000000000001UL, false),
        ("div", [5e-324d, -0.5d], "0", -16, 0x0000000000000000UL, true),
        ("add", [2.2250738585072014e-308d, 0.5d], "500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000022250738585072014", -324, 0x3FE0000000000000UL, false),
        ("sub", [2.2250738585072014e-308d, 0.5d], "-499999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999977749261414927986", -324, 0xBFE0000000000000UL, false),
        ("mul", [2.2250738585072014e-308d, 0.5d], "111253692925360070", -325, 0x0008000000000000UL, false),
        ("div", [2.2250738585072014e-308d, 0.5d], "0", -16, 0x0000000000000000UL, true),
        ("add", [1d, 1e-16d], "10000000000000001", -16, 0x3FF0000000000000UL, false),
        ("sub", [1d, 1e-16d], "9999999999999999", -16, 0x3FEFFFFFFFFFFFFFUL, false),
        ("mul", [1d, 1e-16d], "1", -16, 0x3C9CD2B297D889BCUL, false),
        ("div", [1d, 1e-16d], "100000000000000000000000000000000", -16, 0x4341C37937E08000UL, true),
        ("add", [1d, 1e+16d], "10000000000000001", 0, 0x4341C37937E08000UL, false),
        ("sub", [1d, 1e+16d], "-9999999999999999", 0, 0xC341C37937E08000UL, false),
        ("mul", [1d, 1e+16d], "1", 16, 0x4341C37937E08000UL, true),
        ("div", [1d, 1e+16d], "1", -16, 0x3C9CD2B297D889BCUL, false),
        ("add", [123456.789d, 0.001d], "123456790", -3, 0x40FE240CA3D70A3DUL, false),
        ("sub", [123456.789d, 0.001d], "123456788", -3, 0x40FE240C9BA5E354UL, false),
        ("mul", [123456.789d, 0.001d], "123456789", -6, 0x405EDD3C07EE0B0BUL, false),
        ("div", [123456.789d, 0.001d], "1234567890000000000000000", -16, 0x419D6F3454000000UL, true),
        ("add", [1e-20d, 1e+20d], "10000000000000000000000000000000000000001", -20, 0x4415AF1D78B58C40UL, false),
        ("sub", [1e-20d, 1e+20d], "-9999999999999999999999999999999999999999", -20, 0xC415AF1D78B58C40UL, false),
        ("mul", [1e-20d, 1e+20d], "1", 0, 0x3FF0000000000000UL, true),
        ("div", [1e-20d, 1e+20d], "0", -16, 0x0000000000000000UL, true),
        ("add", [4.35d, 100d], "10435", -2, 0x405A166666666666UL, false),
        ("sub", [4.35d, 100d], "-9565", -2, 0xC057E9999999999AUL, false),
        ("mul", [4.35d, 100d], "435", 0, 0x407B300000000000UL, true),
        ("div", [4.35d, 100d], "435000000000000", -16, 0x3FA645A1CAC08312UL, false),
        ("add", [1.005d, 1000d], "1001005", -3, 0x408F480A3D70A3D7UL, false),
        ("sub", [1.005d, 1000d], "-998995", -3, 0xC08F37F5C28F5C29UL, false),
        ("mul", [1.005d, 1000d], "1005", 0, 0x408F680000000000UL, true),
        ("div", [1.005d, 1000d], "10050000000000", -16, 0x3F507746887A8D65UL, false),
        ("add", [9.007199254740992e+15d, 1d], "9007199254740993", 0, 0x4340000000000000UL, false),
        ("sub", [9.007199254740992e+15d, 1d], "9007199254740991", 0, 0x433FFFFFFFFFFFFFUL, true),
        ("mul", [9.007199254740992e+15d, 1d], "9007199254740992", 0, 0x4340000000000000UL, true),
        ("div", [9.007199254740992e+15d, 1d], "90071992547409920000000000000000", -16, 0x4340000000000000UL, true),
        ("add", [-1.5d, 2.25d], "75", -2, 0x3FE8000000000000UL, true),
        ("sub", [-1.5d, 2.25d], "-375", -2, 0xC00E000000000000UL, true),
        ("mul", [-1.5d, 2.25d], "-3375", -3, 0xC00B000000000000UL, true),
        ("div", [-1.5d, 2.25d], "-6666666666666667", -16, 0xBFE5555555555556UL, false),
        ("add", [1d, 3d, 3d], "7", 0, 0x401C000000000000UL, true),
        ("sub", [1d, 3d, 3d], "-5", 0, 0xC014000000000000UL, true),
        ("mul", [1d, 3d, 3d], "9", 0, 0x4022000000000000UL, true),
        ("div", [1d, 3d, 3d], "1111111111111111", -16, 0x3FBC71C71C71C71CUL, false),
        ("add", [10d, 3d, 3d, 3d], "19", 0, 0x4033000000000000UL, true),
        ("sub", [10d, 3d, 3d, 3d], "1", 0, 0x3FF0000000000000UL, true),
        ("mul", [10d, 3d, 3d, 3d], "27", 1, 0x4070E00000000000UL, true),
        ("div", [10d, 3d, 3d, 3d], "3703703703703704", -16, 0x3FD7B425ED097B43UL, false),
        ("add", [0.1d, 0.2d, 0.3d], "6", -1, 0x3FE3333333333333UL, false),
        ("sub", [0.1d, 0.2d, 0.3d], "-4", -1, 0xBFD999999999999AUL, false),
        ("mul", [0.1d, 0.2d, 0.3d], "6", -3, 0x3F789374BC6A7EFAUL, false),
        ("div", [0.1d, 0.2d, 0.3d], "16666666666666667", -16, 0x3FFAAAAAAAAAAAABUL, false),
        ("add", [1e+308d, 10d, 0.1d], "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101", -1, 0x7FE1CCF385EBC8A0UL, false),
        ("sub", [1e+308d, 10d, 0.1d], "999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999899", -1, 0x7FE1CCF385EBC8A0UL, false),
        ("mul", [1e+308d, 10d, 0.1d], "1", 308, 0x7FE1CCF385EBC8A0UL, false),
        ("div", [1e+308d, 10d, 0.1d], "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", -16, 0x7FE1CCF385EBC8A0UL, false),
        ("add", [5e-324d, 1e-10d, 1e+10d], "10000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005", -324, 0x4202A05F20000000UL, false),
        ("sub", [5e-324d, 1e-10d, 1e+10d], "-10000000000000000000099999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999995", -324, 0xC202A05F20000000UL, false),
        ("mul", [5e-324d, 1e-10d, 1e+10d], "5", -324, 0x0000000000000001UL, false),
        ("div", [5e-324d, 1e-10d, 1e+10d], "0", -16, 0x0000000000000000UL, true),
    ];

    private static readonly (string Operation, double[] Values, string Panic)[] s_panicCases =
    [
        ("add", [double.NaN, 1d], "Cannot create a Decimal from NaN"),
        ("sub", [double.NaN, 1d], "Cannot create a Decimal from NaN"),
        ("mul", [double.NaN, 1d], "Cannot create a Decimal from NaN"),
        ("div", [double.NaN, 1d], "Cannot create a Decimal from NaN"),
        ("add", [1d, double.NaN], "Cannot create a Decimal from NaN"),
        ("sub", [1d, double.NaN], "Cannot create a Decimal from NaN"),
        ("mul", [1d, double.NaN], "Cannot create a Decimal from NaN"),
        ("div", [1d, double.NaN], "Cannot create a Decimal from NaN"),
        ("add", [double.PositiveInfinity, 1d], "Cannot create a Decimal from +Inf"),
        ("sub", [double.PositiveInfinity, 1d], "Cannot create a Decimal from +Inf"),
        ("mul", [double.PositiveInfinity, 1d], "Cannot create a Decimal from +Inf"),
        ("div", [double.PositiveInfinity, 1d], "Cannot create a Decimal from +Inf"),
        ("add", [1d, double.NegativeInfinity], "Cannot create a Decimal from -Inf"),
        ("sub", [1d, double.NegativeInfinity], "Cannot create a Decimal from -Inf"),
        ("mul", [1d, double.NegativeInfinity], "Cannot create a Decimal from -Inf"),
        ("div", [1d, double.NegativeInfinity], "Cannot create a Decimal from -Inf"),
        ("div", [1d, 0d], "decimal division by 0"),
        ("div", [0d, 0d], "decimal division by 0"),
        ("div", [-3d, -0d], "decimal division by 0"),
    ];

    private static readonly (string Operation, long LeftCoefficient, int LeftExponent, long RightCoefficient, int RightExponent, string Coefficient, int Exponent, ulong Bits, bool Exact)[] s_newResultCases =
    [
        ("div", 1L, 2147483627, 1L, 2147483627, "10000000000000000", -16, 0x3FF0000000000000UL, true),
        ("div", 12345L, -3, 7L, 2, "176357142857143", -16, 0x3F920F18C0651CDDUL, false),
        ("div", -12345L, -3, -7L, 2, "176357142857143", -16, 0x3F920F18C0651CDDUL, false),
        ("div", 5L, -17, 1L, 0, "1", -16, 0x3C9CD2B297D889BCUL, false),
        ("div", -15L, -17, 1L, 0, "-2", -16, 0xBCACD2B297D889BCUL, false),
        ("add", 5L, -3, 7L, 4, "70000005", -3, 0x40F11700147AE148UL, false),
        ("sub", 5L, 30, 5L, 30, "0", 30, 0x0000000000000000UL, true),
        ("mul", -5L, -30, 5L, 30, "-25", 0, 0xC039000000000000UL, true),
        ("div", 7L, -400, 3L, 400, "0", -16, 0x0000000000000000UL, true),
    ];

    private static readonly (string Operation, long LeftCoefficient, int LeftExponent, long RightCoefficient, int RightExponent, string Panic)[] s_newPanicCases =
    [
        ("mul", 1L, 2147483647, 1L, 1, "exponent 2147483648 overflows an int32!"),
        ("mul", 1L, -2147483648, 1L, -1, "exponent -2147483649 overflows an int32!"),
        ("div", 1L, 2147483647, 1L, 0, "overflow in decimal QuoRem"),
        ("div", 1L, -2147483648, 1L, 17, "overflow in decimal QuoRem"),
        ("div", 5L, 0, 0L, 7, "decimal division by 0"),
    ];

    /// <summary>
    /// Verifies <c>NewFromFloat</c> keeps the shortest round-trip digits and that <c>Float64</c> returns the
    /// original value.
    /// </summary>
    [TestMethod]
    public void FromFloatMatchesGo()
    {
        foreach ((double value, string coefficient, int exponent, ulong bits, bool exact) in s_fromFloatCases)
        {
            AssertDecimal(GoShopspringDecimal.FromFloat(value), coefficient, exponent, bits, exact, Format(value));
        }
    }

    /// <summary>
    /// Verifies <c>Add</c>, <c>Sub</c>, <c>Mul</c>, and <c>Div</c> chained as Sprig's <c>execDecimalOp</c> chains
    /// them: the exact coefficient and exponent, and the <c>Float64</c> bits and exact flag.
    /// </summary>
    [TestMethod]
    public void OperationsMatchGo()
    {
        foreach ((string operation, double[] values, string coefficient, int exponent, ulong bits, bool exact) in s_operationCases)
        {
            AssertDecimal(Apply(operation, values), coefficient, exponent, bits, exact, Describe(operation, values));
        }
    }

    /// <summary>
    /// Verifies the panics for NaN and infinite inputs and for division by zero carry Go's panic text.
    /// </summary>
    [TestMethod]
    public void PanicsMatchGo()
    {
        foreach ((string operation, double[] values, string panic) in s_panicCases)
        {
            GoShopspringDecimalPanicException exception = Assert.ThrowsExactly<GoShopspringDecimalPanicException>(
                () => Apply(operation, values),
                Describe(operation, values));
            Assert.AreEqual(panic, exception.Message, Describe(operation, values));
        }
    }

    /// <summary>
    /// Verifies operations on <c>decimal.New</c> values with extreme exponents, including the exponent overflow
    /// panics of <c>Mul</c> and <c>QuoRem</c>.
    /// </summary>
    [TestMethod]
    public void NewOperationsMatchGo()
    {
        foreach (var testCase in s_newResultCases)
        {
            GoShopspringDecimal result = Apply(
                testCase.Operation,
                GoShopspringDecimal.New(testCase.LeftCoefficient, testCase.LeftExponent),
                GoShopspringDecimal.New(testCase.RightCoefficient, testCase.RightExponent));
            AssertDecimal(result, testCase.Coefficient, testCase.Exponent, testCase.Bits, testCase.Exact, testCase.ToString());
        }

        foreach (var testCase in s_newPanicCases)
        {
            GoShopspringDecimalPanicException exception = Assert.ThrowsExactly<GoShopspringDecimalPanicException>(
                () => Apply(
                    testCase.Operation,
                    GoShopspringDecimal.New(testCase.LeftCoefficient, testCase.LeftExponent),
                    GoShopspringDecimal.New(testCase.RightCoefficient, testCase.RightExponent)),
                testCase.ToString());
            Assert.AreEqual(testCase.Panic, exception.Message, testCase.ToString());
        }
    }

    /// <summary>
    /// Verifies the default value is zero, as Go's zero <c>decimal.Decimal</c> is.
    /// </summary>
    [TestMethod]
    public void DefaultIsZero()
    {
        GoShopspringDecimal zero = default;

        Assert.AreEqual(0.0, zero.ToFloat64(out bool exact));
        Assert.IsTrue(exact);
        Assert.AreEqual(0, zero.Cmp(GoShopspringDecimal.FromFloat(-0.0)));
        Assert.AreEqual(-1, zero.Cmp(GoShopspringDecimal.FromFloat(5e-324)));
    }

    private static GoShopspringDecimal Apply(string operation, double[] values)
    {
        GoShopspringDecimal result = GoShopspringDecimal.FromFloat(values[0]);
        foreach (double value in values.AsSpan(1))
        {
            result = Apply(operation, result, GoShopspringDecimal.FromFloat(value));
        }

        return result;
    }

    private static GoShopspringDecimal Apply(string operation, GoShopspringDecimal left, GoShopspringDecimal right)
    {
        return operation switch
        {
            "add" => left.Add(right),
            "sub" => left.Sub(right),
            "mul" => left.Mul(right),
            "div" => left.Div(right),
            _ => throw new ArgumentOutOfRangeException(nameof(operation), operation, "unknown operation"),
        };
    }

    private static void AssertDecimal(GoShopspringDecimal value, string coefficient, int exponent, ulong bits, bool exact, string context)
    {
        Assert.AreEqual(coefficient, value.Coefficient.ToString(CultureInfo.InvariantCulture), context);
        Assert.AreEqual(exponent, value.Exponent, context);
        double result = value.ToFloat64(out bool actualExact);
        Assert.AreEqual(bits, BitConverter.DoubleToUInt64Bits(result), $"{context}: {Format(result)}");
        Assert.AreEqual(exact, actualExact, context);
    }

    private static string Describe(string operation, double[] values)
    {
        return operation + " " + string.Join(" ", values.Select(Format));
    }

    private static string Format(double value)
    {
        return value.ToString("R", CultureInfo.InvariantCulture);
    }
}
