using Picket.Engine;
using System.Diagnostics.CodeAnalysis;

namespace Picket.Report;

/// <summary>
/// Writes Gitleaks <c>--report-format template</c> reports with a port of Go's text/template and the Sprig function
/// map Gitleaks 8.30.1 registers (report/template.go).
/// </summary>
/// <remarks>
/// Templates read the same <c>[]report.Finding</c> value Gitleaks passes, so field names, Go formatting, method
/// sets, and error text match. Execution runs on a thread with a large stack so deep template recursion reaches
/// Go's limits instead of overflowing the .NET stack.
/// </remarks>
public sealed class GitleaksTemplateReportWriter
{
    private const int ExecutionStackBytes = 1 << 30;

    private readonly GoTemplate _template;

    private GitleaksTemplateReportWriter(GoTemplate template)
    {
        _template = template;
    }

    /// <summary>
    /// Parses template text as Gitleaks' <c>NewTemplateReporter</c> does.
    /// </summary>
    /// <param name="templateText">The raw template file bytes.</param>
    /// <param name="writer">The writer on success.</param>
    /// <param name="error">On failure, the Go parse error text, such as <c>template: custom:1: unexpected "}" in operand</c>,
    /// in the <see cref="GitleaksText" /> byte convention.</param>
    /// <returns><see langword="true" /> when the template parses.</returns>
    public static bool TryCreate(
        byte[] templateText,
        [NotNullWhen(true)] out GitleaksTemplateReportWriter? writer,
        [NotNullWhen(false)] out string? error)
    {
        ArgumentNullException.ThrowIfNull(templateText);
        GoTemplate? template = null;
        string? parseError = null;
        RunWithLargeStack(() =>
        {
            try
            {
                template = GitleaksTemplateFunctions.ParseTemplate(templateText);
            }
            catch (GoTemplateException exception)
            {
                parseError = GitleaksText.Decode(exception.GoMessage);
            }
        });

        if (template is null)
        {
            writer = null;
            error = parseError ?? "template: parse failed";
            return false;
        }

        writer = new GitleaksTemplateReportWriter(template);
        error = null;
        return true;
    }

    /// <summary>
    /// Executes the template over findings.
    /// </summary>
    /// <param name="findings">The findings Gitleaks would pass to the reporter.</param>
    /// <returns>The output written before any error, and the error.</returns>
    public GitleaksTemplateResult Execute(IReadOnlyList<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var output = new GoByteBuilder();
        string? error = null;
        bool fatal = false;
        RunWithLargeStack(() =>
        {
            try
            {
                _template.Execute(output, GitleaksTemplateData.Create(findings));
            }
            catch (GoTemplateException exception)
            {
                error = GitleaksText.Decode(exception.GoMessage);
            }
            catch (GoFatalException exception)
            {
                error = exception.Message;
                fatal = true;
            }
        });

        return new GitleaksTemplateResult(GitleaksText.Decode(output.AsSpan()), error, fatal);
    }

    /// <summary>
    /// Parses and executes a template, throwing on failure.
    /// </summary>
    /// <param name="findings">The findings.</param>
    /// <param name="templateText">The template text.</param>
    /// <returns>The report text.</returns>
    /// <exception cref="InvalidDataException">The template does not parse or fails while executing.</exception>
    public static string Write(IReadOnlyList<Finding> findings, string templateText)
    {
        ArgumentNullException.ThrowIfNull(templateText);
        if (!TryCreate(GitleaksText.GetBytes(templateText), out GitleaksTemplateReportWriter? writer, out string? error))
        {
            throw new InvalidDataException(error);
        }

        GitleaksTemplateResult result = writer.Execute(findings);
        if (result.Error is not null)
        {
            throw new InvalidDataException(result.Error);
        }

        return result.Output;
    }

    private static void RunWithLargeStack(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(
            () =>
            {
                try
                {
                    action();
                }
                catch (Exception exception)
                {
                    failure = exception;
                }
            },
            ExecutionStackBytes);
        thread.Start();
        thread.Join();
        if (failure is not null)
        {
            throw new InvalidOperationException("template execution failed", failure);
        }
    }
}
