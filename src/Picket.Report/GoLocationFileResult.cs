namespace Picket.Report;

/// <summary>
/// The outcome of reading time zone data, distinguishing a missing file, which Go skips, from other errors.
/// </summary>
internal enum GoLocationFileResult
{
    /// <summary>The data was read.</summary>
    Success,

    /// <summary>The file does not exist (<c>ENOENT</c>).</summary>
    NotFound,

    /// <summary>Another error occurred.</summary>
    Error,
}
