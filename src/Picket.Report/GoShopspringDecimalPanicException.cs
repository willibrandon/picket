namespace Picket.Report;

/// <summary>
/// A panic raised by <see cref="GoShopspringDecimal" />, carrying the text of the panic value that
/// <c>github.com/shopspring/decimal</c> v1.4.0 raises, such as <c>decimal division by 0</c>.
/// </summary>
internal sealed class GoShopspringDecimalPanicException : Exception
{
    /// <summary>Creates the exception.</summary>
    /// <param name="message">The Go panic value text.</param>
    internal GoShopspringDecimalPanicException(string message)
        : base(message)
    {
    }
}
