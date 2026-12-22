namespace Picket.Sources;

/// <summary>
/// The parts of an entry's <c>fs.DirEntry</c> and <c>Info</c> that <see cref="GitleaksDirectoryWalker" /> reads.
/// </summary>
/// <param name="IsDirectory">Whether the entry is a directory, not counting a link to one.</param>
/// <param name="IsSymbolicLink">Whether the entry is a symbolic link.</param>
/// <param name="Size">The entry's own size; for a link, the length of the path it stores.</param>
internal readonly record struct GitleaksDirectoryEntry(bool IsDirectory, bool IsSymbolicLink, long Size);
