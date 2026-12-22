namespace Picket.Report;

/// <summary>
/// The outcome of executing a Gitleaks report template.
/// </summary>
/// <param name="Output">The text written before execution stopped, in the <see cref="Picket.Engine.GitleaksText" />
/// byte convention.</param>
/// <param name="Error">The Go execution error text, or <see langword="null" /> on success.</param>
/// <param name="IsFatal">Whether the error is a Go fatal runtime error, such as a stack overflow, that ends Gitleaks
/// with exit code 2 instead of a logged error.</param>
public sealed record GitleaksTemplateResult(string Output, string? Error, bool IsFatal);
