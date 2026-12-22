using Picket.Sources;
using System.Globalization;
using System.IO.Compression;
using System.IO.Hashing;
using System.Text;
using ZstdSharp;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="DirectorySource" />.
/// </summary>
[TestClass]
public sealed class DirectorySourceTests
{
    /// <summary>
    /// Verifies that compatibility enumeration does not apply Scout's default ignore behavior.
    /// </summary>
    [TestMethod]
    public void EnumerateIncludesGitIgnoredAndHiddenFilesForCompatibility()
    {
        string root = CreateTempDirectory();
        try
        {
            File.WriteAllText(Path.Combine(root, ".picketignore"), "picket-ignored.txt");
            File.WriteAllText(Path.Combine(root, ".gitignore"), "ignored.txt");
            File.WriteAllText(Path.Combine(root, "ignored.txt"), "secret");
            File.WriteAllText(Path.Combine(root, "picket-ignored.txt"), "secret");
            File.WriteAllText(Path.Combine(root, ".hidden"), "hidden");

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.Contains(".hidden", displayPaths);
            Assert.Contains(".gitignore", displayPaths);
            Assert.Contains(".picketignore", displayPaths);
            Assert.Contains("ignored.txt", displayPaths);
            Assert.Contains("picket-ignored.txt", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that native enumeration can apply per-directory .picketignore rules.
    /// </summary>
    [TestMethod]
    public void EnumerateCanApplyPicketIgnoreFiles()
    {
        string root = CreateTempDirectory();
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "secrets"));
            Directory.CreateDirectory(Path.Combine(root, "keep"));
            File.WriteAllText(Path.Combine(root, ".picketignore"), "secrets/\n*.tmp\n");
            File.WriteAllText(Path.Combine(root, "secrets", "token.txt"), "token-12345");
            File.WriteAllText(Path.Combine(root, "keep", "scratch.tmp"), "token-23456");
            File.WriteAllText(Path.Combine(root, "keep", "token.txt"), "token-34567");

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, readPicketIgnoreFiles: true));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.Contains(".picketignore", displayPaths);
            Assert.Contains("keep/token.txt", displayPaths);
            Assert.DoesNotContain("secrets/token.txt", displayPaths);
            Assert.DoesNotContain("keep/scratch.tmp", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that native enumeration can apply Scout standard ignore, Git ignore, and hidden-file policy.
    /// </summary>
    [TestMethod]
    public void EnumerateCanApplyNativeScoutIgnorePolicy()
    {
        string root = CreateTempDirectory();
        try
        {
            Directory.CreateDirectory(Path.Combine(root, ".git"));
            File.WriteAllText(Path.Combine(root, ".gitignore"), "git-ignored.txt\n");
            File.WriteAllText(Path.Combine(root, ".ignore"), "dot-ignored.txt\n");
            File.WriteAllText(Path.Combine(root, ".hidden.txt"), "token-12345");
            File.WriteAllText(Path.Combine(root, "git-ignored.txt"), "token-23456");
            File.WriteAllText(Path.Combine(root, "dot-ignored.txt"), "token-34567");
            File.WriteAllText(Path.Combine(root, "keep.txt"), "token-45678");

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                readIgnoreFiles: true,
                readGitIgnoreFiles: true,
                readGlobalGitIgnore: true,
                ignoreHidden: true,
                readParentIgnoreFiles: true));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.Contains("keep.txt", displayPaths);
            Assert.DoesNotContain(".gitignore", displayPaths);
            Assert.DoesNotContain(".ignore", displayPaths);
            Assert.DoesNotContain(".hidden.txt", displayPaths);
            Assert.DoesNotContain("git-ignored.txt", displayPaths);
            Assert.DoesNotContain("dot-ignored.txt", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that native enumeration can apply explicit ignore files through Scout.
    /// </summary>
    [TestMethod]
    public void EnumerateCanApplyExplicitIgnoreFile()
    {
        string root = CreateTempDirectory();
        try
        {
            string ignorePath = Path.Combine(root, "picket.ignore");
            File.WriteAllText(ignorePath, "ignored.txt\n");
            File.WriteAllText(Path.Combine(root, "ignored.txt"), "token-12345");
            File.WriteAllText(Path.Combine(root, "keep.txt"), "token-23456");

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, ignoreFilePaths: [ignorePath]));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.Contains("keep.txt", displayPaths);
            Assert.DoesNotContain("ignored.txt", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that path allowlists reuse decisions for shared directory ancestry.
    /// </summary>
    [TestMethod]
    public void EnumerateCachesSharedAncestorPathAllowlistDecisions()
    {
        string root = CreateTempDirectory();
        try
        {
            string sharedDirectory = Path.Combine(root, "shared");
            Directory.CreateDirectory(sharedDirectory);
            File.WriteAllText(Path.Combine(sharedDirectory, "first.txt"), "token-12345");
            File.WriteAllText(Path.Combine(sharedDirectory, "second.txt"), "token-23456");
            File.WriteAllText(Path.Combine(root, "keep.txt"), "token-34567");
            var pathChecks = new Dictionary<string, int>(StringComparer.Ordinal);

            bool IsPathAllowed(string path)
            {
                pathChecks[path] = pathChecks.GetValueOrDefault(path) + 1;
                return path == "shared";
            }

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                isPathAllowed: IsPathAllowed));

            Assert.HasCount(1, files);
            Assert.AreEqual("keep.txt", files[0].DisplayPath);
            Assert.AreEqual(1, pathChecks["shared"]);
            Assert.AreEqual(1, pathChecks["keep.txt"]);

            // Gitleaks skips an allowlisted directory, so it never checks the paths of the files in it.
            Assert.IsFalse(pathChecks.ContainsKey("shared/first.txt"));
            Assert.IsFalse(pathChecks.ContainsKey("shared/second.txt"));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that invalid Scout patterns in explicit ignore files use the source-enumeration exception contract.
    /// </summary>
    [TestMethod]
    public void EnumerateRejectsInvalidExplicitIgnorePattern()
    {
        string root = CreateTempDirectory();
        try
        {
            string ignorePath = Path.Combine(root, "picket.ignore");
            File.WriteAllText(ignorePath, "[z-a]\n");

            InvalidDataException exception = Assert.ThrowsExactly<InvalidDataException>(
                () => DirectorySource.Enumerate(new DirectoryScanOptions(root, ignoreFilePaths: [ignorePath])));

            Assert.Contains($"invalid ignore pattern in '{ignorePath}'", exception.Message);
            Assert.DoesNotContain("Scout.IO.Globbing", exception.Message);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that the max-target byte cap filters large files before scanning.
    /// </summary>
    [TestMethod]
    public void EnumerateAppliesMaxTargetBytes()
    {
        string root = CreateTempDirectory();
        try
        {
            File.WriteAllText(Path.Combine(root, "small.txt"), "123");
            File.WriteAllText(Path.Combine(root, "large.txt"), "123456");

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxTargetBytes: 3));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.Contains("small.txt", displayPaths);
            Assert.DoesNotContain("large.txt", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that a strict scan reports an oversized file before the path allowlist skips it, but not a file in an
    /// allowlisted directory, which Gitleaks never walks (sources/files.go scanTargets).
    /// </summary>
    [TestMethod]
    public void EnumerateReportsLargeFileBeforeApplyingPathAllowlist()
    {
        string root = CreateTempDirectory();
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "skipped"));
            File.WriteAllText(Path.Combine(root, "allowed.txt"), "123456");
            File.WriteAllText(Path.Combine(root, "large.txt"), "1234567");
            File.WriteAllText(Path.Combine(root, "skipped", "large.txt"), "12345678");
            File.WriteAllText(Path.Combine(root, "small.txt"), "123");
            var skipped = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxTargetBytes: 3,
                isPathAllowed: path => path is "allowed.txt" or "skipped",
                skippedLargeFileSink: (path, length) => skipped.Add($"{path}={length}")));

            Assert.AreEqual("small.txt", Assert.ContainsSingle(files).DisplayPath);
            Assert.AreEqual("allowed.txt=6,large.txt=7", string.Join(',', skipped));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that a strict scan compares the size of a followed symbolic link itself with the limit, as Gitleaks
    /// does through <c>fs.DirEntry.Info</c>, both in a walk and when the link is the scan target.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public void EnumerateMeasuresSymbolicLinkItselfAgainstMaxTargetBytes()
    {
        string root = CreateTempDirectory();
        try
        {
            File.WriteAllText(Path.Combine(root, "large.txt"), new string('x', 64));
            string linkPath = Path.Combine(root, "link.txt");
            File.CreateSymbolicLink(linkPath, "large.txt");
            var skipped = new List<string>();

            IReadOnlyList<SourceFile> walked = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxTargetBytes: 32,
                followSymbolicLinks: true,
                skippedLargeFileSink: (path, length) => skipped.Add($"{path}={length}")));
            IReadOnlyList<SourceFile> target = DirectorySource.Enumerate(new DirectoryScanOptions(
                linkPath,
                maxTargetBytes: 32,
                followSymbolicLinks: true,
                skippedLargeFileSink: (path, length) => skipped.Add($"{path}={length}")));

            SourceFile walkedLink = Assert.ContainsSingle(walked);
            Assert.AreEqual("large.txt", walkedLink.DisplayPath);
            Assert.AreEqual("link.txt", walkedLink.SymlinkDisplayPath);
            Assert.AreEqual(64, walkedLink.Length);
            SourceFile targetLink = Assert.ContainsSingle(target);
            Assert.AreEqual("large.txt", targetLink.DisplayPath);
            Assert.AreEqual("link.txt", targetLink.SymlinkDisplayPath);
            Assert.AreEqual("large.txt=64", string.Join(',', skipped));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that followed symlink files keep both resolved target and symlink report paths.
    /// </summary>
    [TestMethod]
    public void EnumerateReportsSymlinkFileWhenFollowingSymlinks()
    {
        string root = CreateTempDirectory();
        try
        {
            string targetDirectory = Path.Combine(root, ".hidden");
            Directory.CreateDirectory(targetDirectory);
            string targetPath = Path.Combine(targetDirectory, "target.txt");
            string linkPath = Path.Combine(root, "link.txt");
            File.WriteAllText(targetPath, "token-12345");
            File.CreateSymbolicLink(linkPath, targetPath);

            IReadOnlyList<SourceFile> defaultFiles = DirectorySource.Enumerate(new DirectoryScanOptions(root));
            IReadOnlyList<SourceFile> followedFiles = DirectorySource.Enumerate(new DirectoryScanOptions(root, followSymbolicLinks: true));
            SourceFile? symlinkFile = followedFiles.FirstOrDefault(file => file.SymlinkDisplayPath == "link.txt");

            Assert.DoesNotContain("link.txt", defaultFiles.Select(file => file.SymlinkDisplayPath));
            Assert.HasCount(1, defaultFiles);
            Assert.HasCount(2, followedFiles);
            Assert.IsNotNull(symlinkFile);
            Assert.AreEqual(".hidden/target.txt", symlinkFile.DisplayPath);
            Assert.AreEqual(GetExpectedResolvedPath(targetPath), symlinkFile.FullPath);
            Assert.AreEqual("token-12345", Encoding.UTF8.GetString(symlinkFile.ReadAllBytes()));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that a scan root reached through a symbolic-link ancestor retains its selected path boundary.
    /// </summary>
    [TestMethod]
    public void EnumerateSupportsRootPathThroughSymbolicLinkAncestor()
    {
        string root = CreateTempDirectory();
        try
        {
            string realParentPath = Path.Combine(root, "real");
            string realRootPath = Path.Combine(realParentPath, "scan");
            string aliasParentPath = Path.Combine(root, "alias");
            Directory.CreateDirectory(realRootPath);
            Directory.CreateSymbolicLink(aliasParentPath, realParentPath);
            File.WriteAllText(Path.Combine(realRootPath, "secret.txt"), "token-12345");

            string aliasRootPath = Path.Combine(aliasParentPath, "scan");
            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(
                new DirectoryScanOptions(aliasRootPath, followSymbolicLinks: true));

            SourceFile file = Assert.ContainsSingle(files);
            Assert.AreEqual("secret.txt", file.DisplayPath);
            Assert.AreEqual(string.Empty, file.SymlinkDisplayPath);
            Assert.AreEqual("token-12345", Encoding.UTF8.GetString(file.ReadAllBytes()));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies equivalent Unix path aliases do not make an in-root file symlink appear to escape the scan root.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public void EnumerateAcceptsSymlinkTargetThroughEquivalentRootAlias()
    {
        string root = CreateTempDirectory();
        try
        {
            string realRootPath = Path.Combine(root, "real");
            string aliasRootPath = Path.Combine(root, "alias");
            string targetDirectory = Path.Combine(realRootPath, ".hidden");
            Directory.CreateDirectory(targetDirectory);
            Directory.CreateSymbolicLink(aliasRootPath, realRootPath);
            string targetPath = Path.Combine(targetDirectory, "target.txt");
            string aliasTargetPath = Path.Combine(aliasRootPath, ".hidden", "target.txt");
            string linkPath = Path.Combine(realRootPath, "link.txt");
            File.WriteAllText(targetPath, "token-12345");
            File.CreateSymbolicLink(linkPath, aliasTargetPath);

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(
                new DirectoryScanOptions(realRootPath, followSymbolicLinks: true));
            SourceFile? symlinkFile = files.FirstOrDefault(file => file.SymlinkDisplayPath == "link.txt");

            Assert.HasCount(2, files);
            Assert.IsNotNull(symlinkFile);
            Assert.AreEqual(".hidden/target.txt", symlinkFile.DisplayPath);
            Assert.AreEqual(GetExpectedResolvedPath(targetPath), symlinkFile.FullPath);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies followed directory symlinks do not escape the scan root.
    /// </summary>
    [TestMethod]
    public void EnumerateDoesNotFollowSymlinkFilesOutsideRoot()
    {
        string root = CreateTempDirectory();
        string outsideRoot = CreateTempDirectory();
        try
        {
            string outsidePath = Path.Combine(outsideRoot, "outside.txt");
            string linkPath = Path.Combine(root, "outside-link.txt");
            File.WriteAllText(outsidePath, "token-12345");
            File.CreateSymbolicLink(linkPath, outsidePath);

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, followSymbolicLinks: true));

            Assert.DoesNotContain("outside-link.txt", files.Select(file => file.SymlinkDisplayPath));
            Assert.DoesNotContain("../", string.Join('\n', files.Select(file => file.DisplayPath)));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
            Directory.Delete(outsideRoot, recursive: true);
        }
    }

    /// <summary>
    /// Verifies followed directory symlinks keep both resolved target and symlink report paths.
    /// </summary>
    [TestMethod]
    public void EnumerateReportsDirectorySymlinkFileWhenFollowingSymlinks()
    {
        string root = CreateTempDirectory();
        try
        {
            string targetDirectory = Path.Combine(root, "target");
            string targetPath = Path.Combine(targetDirectory, "secret.txt");
            string linkPath = Path.Combine(root, "link");
            Directory.CreateDirectory(targetDirectory);
            File.WriteAllText(targetPath, "token-12345");
            Directory.CreateSymbolicLink(linkPath, targetDirectory);

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, followSymbolicLinks: true));
            SourceFile? symlinkFile = files.FirstOrDefault(file => file.SymlinkDisplayPath == "link/secret.txt");

            Assert.IsNotNull(symlinkFile);
            Assert.AreEqual("target/secret.txt", symlinkFile.DisplayPath);
            Assert.AreEqual(GetExpectedResolvedPath(targetPath), symlinkFile.FullPath);
            Assert.AreEqual("token-12345", Encoding.UTF8.GetString(symlinkFile.ReadAllBytes()));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies followed directory symlinks do not escape the scan root.
    /// </summary>
    [TestMethod]
    public void EnumerateDoesNotFollowDirectorySymlinksOutsideRoot()
    {
        string root = CreateTempDirectory();
        string outsideRoot = CreateTempDirectory();
        try
        {
            string outsidePath = Path.Combine(outsideRoot, "secret.txt");
            string linkPath = Path.Combine(root, "outside");
            File.WriteAllText(outsidePath, "token-12345");
            Directory.CreateSymbolicLink(linkPath, outsideRoot);

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, followSymbolicLinks: true));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];
            string[] symlinkDisplayPaths = [.. files.Select(file => file.SymlinkDisplayPath)];
            string[] fullPaths = [.. files.Select(file => file.FullPath)];

            Assert.DoesNotContain("outside/secret.txt", displayPaths);
            Assert.DoesNotContain("outside/secret.txt", symlinkDisplayPaths);
            Assert.DoesNotContain(Path.GetFullPath(outsidePath), fullPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
            Directory.Delete(outsideRoot, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive containers are skipped when archive traversal is disabled.
    /// </summary>
    [TestMethod]
    public void EnumerateSkipsZipArchivesByDefault()
    {
        string root = CreateTempDirectory();
        try
        {
            WriteZipFile(Path.Combine(root, "secrets.zip"), ("secret.txt", "token-12345"));

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.DoesNotContain("secrets.zip", displayPaths);
            Assert.DoesNotContain("secrets.zip!secret.txt", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that compatibility enumeration scans archive-magic content whose path is not an archive name.
    /// </summary>
    [TestMethod]
    public void EnumerateCompatibilityUsesArchivePathIdentification()
    {
        string root = CreateTempDirectory();
        try
        {
            File.WriteAllBytes(Path.Combine(root, "payload.bin"), CreateZipBytes(("secret.txt", "token-12345"u8.ToArray())));
            File.WriteAllText(Path.Combine(root, "plain.zip"), "token-23456");

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.Contains("payload.bin", displayPaths);
            Assert.DoesNotContain("plain.zip", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that native enumeration can identify archive containers from their content.
    /// </summary>
    [TestMethod]
    public void EnumerateNativeUsesArchiveContentIdentification()
    {
        string root = CreateTempDirectory();
        try
        {
            File.WriteAllBytes(Path.Combine(root, "payload.bin"), CreateZipBytes(("secret.txt", "token-12345"u8.ToArray())));

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                identifyArchivesByContent: true));

            Assert.IsEmpty(files);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that zip archive entries are yielded as virtual source files when archive traversal is enabled.
    /// </summary>
    [TestMethod]
    public void EnumerateExpandsZipArchivesWhenDepthEnabled()
    {
        string root = CreateTempDirectory();
        try
        {
            WriteZipFile(Path.Combine(root, "secrets.zip"), ("nested/secret.txt", "token-12345"));

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 1));
            SourceFile? file = files.FirstOrDefault(file => file.DisplayPath == "secrets.zip!nested/secret.txt");

            Assert.IsNotNull(file);
            Assert.AreEqual("token-12345", Encoding.UTF8.GetString(file.ReadAllBytes()));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that tar archive entries are yielded as virtual source files when archive traversal is enabled.
    /// </summary>
    [TestMethod]
    public void EnumerateExpandsTarArchivesWhenDepthEnabled()
    {
        string root = CreateTempDirectory();
        try
        {
            File.WriteAllBytes(Path.Combine(root, "secrets.tar"), TarTestData.CreateTarBytes(("nested/secret.txt", Encoding.UTF8.GetBytes("token-12345"))));

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 1));
            SourceFile? file = files.FirstOrDefault(file => file.DisplayPath == "secrets.tar!nested/secret.txt");

            Assert.IsNotNull(file);
            Assert.AreEqual("token-12345", Encoding.UTF8.GetString(file.ReadAllBytes()));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that gzip-compressed tar archive entries are yielded with archive provenance.
    /// </summary>
    [TestMethod]
    public void EnumerateExpandsGzipTarArchivesWhenDepthEnabled()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] tarBytes = TarTestData.CreateTarBytes(("nested/secret.txt", Encoding.UTF8.GetBytes("token-12345")));
            File.WriteAllBytes(Path.Combine(root, "secrets.tar.gz"), TarTestData.CreateGzipBytes(tarBytes));

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 1));
            SourceFile? file = files.FirstOrDefault(file => file.DisplayPath == "secrets.tar.gz!nested/secret.txt");

            Assert.IsNotNull(file);
            Assert.AreEqual("token-12345", Encoding.UTF8.GetString(file.ReadAllBytes()));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies gzip-wrapped nested archives do not double-charge the decompressed tar envelope and tar entries.
    /// </summary>
    [TestMethod]
    public void EnumerateChargesGzipTarBytesOnce()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] tarBytes = TarTestData.CreateTarBytes(("nested/secret.txt", Encoding.UTF8.GetBytes("token-12345")));
            File.WriteAllBytes(Path.Combine(root, "secrets.tar.gz"), TarTestData.CreateGzipBytes(tarBytes));
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                maxArchiveBytes: tarBytes.Length,
                warningSink: warnings.Add));
            SourceFile? file = files.FirstOrDefault(file => file.DisplayPath == "secrets.tar.gz!nested/secret.txt");

            Assert.IsNotNull(file);
            Assert.AreEqual("token-12345", Encoding.UTF8.GetString(file.ReadAllBytes()));
            Assert.IsEmpty(warnings);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies gzip-wrapped nested archives are still bounded by the decompressed archive byte cap.
    /// </summary>
    [TestMethod]
    public void EnumerateChecksGzipTarEnvelopeAgainstArchiveByteLimit()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] tarBytes = TarTestData.CreateTarBytes(("nested/secret.txt", Encoding.UTF8.GetBytes("token-12345")));
            File.WriteAllBytes(Path.Combine(root, "secrets.tar.gz"), TarTestData.CreateGzipBytes(tarBytes));
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                maxArchiveBytes: tarBytes.Length - 1,
                warningSink: warnings.Add));

            Assert.IsEmpty(files);
            Assert.HasCount(1, warnings);
            Assert.Contains("archive byte limit reached while reading secrets.tar.gz", warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that gzip nesting consumes archive depth instead of bypassing the configured limit.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsNestedGzipArchiveDepth()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = TarTestData.CreateTarBytes(("nested/secret.txt", Encoding.UTF8.GetBytes("token-12345")));
            for (int i = 0; i < 8; i++)
            {
                content = TarTestData.CreateGzipBytes(content);
            }

            File.WriteAllBytes(Path.Combine(root, "secrets.gz"), content);

            IReadOnlyList<SourceFile> shallowFiles = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 2));
            IReadOnlyList<SourceFile> recursiveFiles = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 9));
            string[] shallowDisplayPaths = [.. shallowFiles.Select(file => file.DisplayPath)];
            string[] recursiveDisplayPaths = [.. recursiveFiles.Select(file => file.DisplayPath)];

            Assert.DoesNotContain("secrets.gz!nested/secret.txt", shallowDisplayPaths);
            Assert.Contains("secrets.gz!nested/secret.txt", recursiveDisplayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that unsafe archive entry paths are skipped before they reach reports or scanners.
    /// </summary>
    [TestMethod]
    public void EnumerateSkipsUnsafeArchiveEntryPaths()
    {
        string root = CreateTempDirectory();
        try
        {
            WriteZipFile(
                Path.Combine(root, "secrets.zip"),
                ("../parent.txt", "parent-token"),
                ("/absolute.txt", "absolute-token"),
                ("C:/drive.txt", "drive-token"),
                ("safe/secret.txt", "token-12345"));

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 1));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.Contains("secrets.zip!safe/secret.txt", displayPaths);
            Assert.DoesNotContain("secrets.zip!../parent.txt", displayPaths);
            Assert.DoesNotContain("secrets.zip!absolute.txt", displayPaths);
            Assert.DoesNotContain("secrets.zip!C:/drive.txt", displayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that nested zip archive traversal honors the configured archive depth.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsZipArchiveDepth()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] innerArchive = CreateZipBytes(("secret.txt", Encoding.UTF8.GetBytes("token-12345")));
            File.WriteAllBytes(Path.Combine(root, "outer.zip"), CreateZipBytes(("inner.zip", innerArchive)));

            IReadOnlyList<SourceFile> shallowFiles = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 1));
            IReadOnlyList<SourceFile> recursiveFiles = DirectorySource.Enumerate(new DirectoryScanOptions(root, maxArchiveDepth: 2));
            string[] shallowDisplayPaths = [.. shallowFiles.Select(file => file.DisplayPath)];
            string[] recursiveDisplayPaths = [.. recursiveFiles.Select(file => file.DisplayPath)];

            Assert.DoesNotContain("outer.zip!inner.zip!secret.txt", shallowDisplayPaths);
            Assert.Contains("outer.zip!inner.zip!secret.txt", recursiveDisplayPaths);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration honors the configured entry-count safety cap.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsArchiveEntryLimit()
    {
        string root = CreateTempDirectory();
        try
        {
            WriteZipFile(
                Path.Combine(root, "secrets.zip"),
                ("first.txt", "token-12345"),
                ("second.txt", "token-23456"));
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                maxArchiveEntries: 1,
                warningSink: warnings.Add));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.HasCount(1, files);
            Assert.Contains("secrets.zip!first.txt", displayPaths);
            Assert.DoesNotContain("secrets.zip!second.txt", displayPaths);
            Assert.HasCount(1, warnings);
            Assert.Contains("archive entry limit reached after 1 entries while reading secrets.zip", warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration honors the configured decompressed byte safety cap.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsArchiveByteLimit()
    {
        string root = CreateTempDirectory();
        try
        {
            WriteZipFile(
                Path.Combine(root, "secrets.zip"),
                ("first.txt", "token-12345"),
                ("second.txt", "token-23456"));
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                maxArchiveBytes: 11,
                warningSink: warnings.Add));
            string[] displayPaths = [.. files.Select(file => file.DisplayPath)];

            Assert.HasCount(1, files);
            Assert.Contains("secrets.zip!first.txt", displayPaths);
            Assert.DoesNotContain("secrets.zip!second.txt", displayPaths);
            Assert.HasCount(1, warnings);
            Assert.Contains("archive byte limit reached while reading secrets.zip", warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that zip size metadata is not trusted for archive byte accounting.
    /// </summary>
    /// <remarks>
    /// The first entry declares far more bytes than it holds. It is rejected for the size mismatch, and the archive
    /// budget is charged only for the bytes actually read, so the next entry still fits.
    /// </remarks>
    [TestMethod]
    public void EnumerateChargesZipEntriesByActualBytesRead()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] archive = CreateZipBytes(
                ("first.txt", Encoding.UTF8.GetBytes(new string('x', 1024))),
                ("second.txt", Encoding.UTF8.GetBytes(new string('y', 1024))));
            OverwriteZipUncompressedSize(archive, "first.txt", 1_000_000);
            File.WriteAllBytes(Path.Combine(root, "secrets.zip"), archive);
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                maxArchiveBytes: 4_096,
                warningSink: warnings.Add));

            SourceFile file = Assert.ContainsSingle(files);
            Assert.AreEqual("secrets.zip!second.txt", file.DisplayPath);
            Assert.HasCount(1024, file.ReadAllBytes());
            Assert.AreEqual(
                "archive size metadata mismatch while reading secrets.zip: 1024 decompressed bytes fell short of declared 1000000 bytes",
                Assert.ContainsSingle(warnings));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration rejects stored entries whose declared size understates the real size.
    /// </summary>
    /// <remarks>
    /// Runtimes before .NET 10.0.16 read a stored entry to its compressed length, so Picket sees the extra bytes.
    /// .NET 10.0.16 (CVE-2026-133285) stops at the declared size, so Picket sees a truncated entry whose CRC-32 no
    /// longer matches. Either way the entry is rejected with one warning.
    /// </remarks>
    [TestMethod]
    public void EnumerateRejectsZipEntryWithUnderstatedUncompressedSize()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] archive = CreateZipBytes(("secret.txt", Encoding.UTF8.GetBytes(new string('x', 1024))));
            OverwriteZipUncompressedSizes(archive, 1);
            File.WriteAllBytes(Path.Combine(root, "secrets.zip"), archive);
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                maxArchiveBytes: 2_048,
                warningSink: warnings.Add));

            Assert.IsEmpty(files);
            Assert.HasCount(1, warnings);
            Assert.IsTrue(
                warnings[0].StartsWith("archive size metadata mismatch while reading secrets.zip: ", StringComparison.Ordinal)
                    || warnings[0].StartsWith("archive checksum mismatch while reading secrets.zip: secret.txt ", StringComparison.Ordinal),
                warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration rejects deflated entries whose declared size understates the real size.
    /// </summary>
    /// <remarks>
    /// The .NET 10 inflater stops at the declared size both before and after 10.0.16, so the hidden bytes are never
    /// read and only the CRC-32 reveals that the entry was cut short.
    /// </remarks>
    [TestMethod]
    public void EnumerateRejectsDeflatedZipEntryWithUnderstatedUncompressedSize()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = Encoding.UTF8.GetBytes(string.Concat(new string('x', 1023), "s"));
            byte[] archive = CreateZipBytes(CompressionLevel.Optimal, ("secret.txt", content));
            OverwriteZipUncompressedSizes(archive, 1);
            File.WriteAllBytes(Path.Combine(root, "secrets.zip"), archive);
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                warningSink: warnings.Add));

            Assert.IsEmpty(files);
            Assert.HasCount(1, warnings);
            Assert.AreEqual(
                string.Concat(
                    "archive checksum mismatch while reading secrets.zip: secret.txt has CRC-32 ",
                    FormatCrc32("x"u8),
                    " but declares ",
                    FormatCrc32(content)),
                warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration rejects entries that end before their declared size.
    /// </summary>
    /// <param name="compressionLevel">The entry compression level, which selects a stored or deflated entry.</param>
    /// <remarks>
    /// Gitleaks' zip reader (klauspost/compress/zip <c>checksumReader</c>) fails such an entry with
    /// <c>io.ErrUnexpectedEOF</c>, while .NET returns the shorter content.
    /// </remarks>
    [TestMethod]
    [DataRow(CompressionLevel.NoCompression)]
    [DataRow(CompressionLevel.Optimal)]
    public void EnumerateRejectsZipEntryWithOverstatedUncompressedSize(CompressionLevel compressionLevel)
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = Encoding.UTF8.GetBytes("token = \"value\"\n");
            byte[] archive = CreateZipBytes(compressionLevel, ("secret.txt", content));
            OverwriteZipUncompressedSizes(archive, content.Length + 10);
            File.WriteAllBytes(Path.Combine(root, "secrets.zip"), archive);
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                warningSink: warnings.Add));

            Assert.IsEmpty(files);
            Assert.AreEqual(
                "archive size metadata mismatch while reading secrets.zip: 16 decompressed bytes fell short of declared 26 bytes",
                Assert.ContainsSingle(warnings));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration scans entries whose stored CRC-32 is zero.
    /// </summary>
    /// <param name="compressionLevel">The entry compression level, which selects a stored or deflated entry.</param>
    /// <remarks>
    /// Gitleaks' zip reader treats a zero CRC-32 without a data descriptor as unset and does not compare it
    /// (klauspost/compress/zip <c>checksumReader.Read</c>), so Gitleaks reports secrets in such an entry.
    /// </remarks>
    [TestMethod]
    [DataRow(CompressionLevel.NoCompression)]
    [DataRow(CompressionLevel.Optimal)]
    public void EnumerateScansZipEntryWithZeroChecksum(CompressionLevel compressionLevel)
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = Encoding.UTF8.GetBytes("token = \"value\"\n");
            byte[] archive = CreateZipBytes(compressionLevel, ("config.txt", content));
            OverwriteZipCrc32(archive, "config.txt", 0);
            File.WriteAllBytes(Path.Combine(root, "secrets.zip"), archive);
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                warningSink: warnings.Add));

            SourceFile file = Assert.ContainsSingle(files);
            Assert.AreEqual("secrets.zip!config.txt", file.DisplayPath);
            CollectionAssert.AreEqual(content, file.ReadAllBytes());
            Assert.IsEmpty(warnings);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration rejects entries whose content does not match the declared CRC-32.
    /// </summary>
    [TestMethod]
    public void EnumerateRejectsZipEntryWithChecksumMismatch()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = Encoding.UTF8.GetBytes("token = \"value\"\n");
            byte[] archive = CreateZipBytes(("first.txt", content), ("second.txt", content), ("third.txt", content));
            OverwriteZipCrc32(archive, "first.txt", 0x0BADF00D);
            OverwriteZipCrc32(archive, "second.txt", 0x0BADF00D);
            File.WriteAllBytes(Path.Combine(root, "secrets.zip"), archive);
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                warningSink: warnings.Add));

            Assert.AreEqual("secrets.zip!third.txt", Assert.ContainsSingle(files).DisplayPath);
            Assert.AreEqual(
                string.Concat(
                    "archive checksum mismatch while reading secrets.zip: first.txt has CRC-32 ",
                    FormatCrc32(content),
                    " but declares 0badf00d"),
                Assert.ContainsSingle(warnings));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration honors the configured compression-ratio safety cap.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsArchiveCompressionRatioLimit()
    {
        string root = CreateTempDirectory();
        try
        {
            WriteCompressedZipFile(
                Path.Combine(root, "secrets.zip"),
                ("secret.txt", string.Concat("token-12345\n", new string('!', 8192))));
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                warningSink: warnings.Add,
                maxArchiveCompressionRatio: 1));

            Assert.IsEmpty(files);
            Assert.HasCount(1, warnings);
            Assert.Contains("archive compression ratio limit reached while reading secrets.zip", warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies zstandard expansion is bounded by the aggregate archive-byte limit.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsZstandardArchiveByteLimit()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = Encoding.UTF8.GetBytes(string.Concat("token-12345\n", new string('!', 8192)));
            File.WriteAllBytes(Path.Combine(root, "secrets.zst"), CreateZstandardBytes(content));
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                maxArchiveBytes: content.Length - 1,
                warningSink: warnings.Add));

            Assert.IsEmpty(files);
            Assert.HasCount(1, warnings);
            Assert.Contains("archive byte limit reached while reading secrets.zst", warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies zstandard expansion is bounded by the per-target byte limit.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsZstandardTargetByteLimit()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = Encoding.UTF8.GetBytes(string.Concat("token-12345\n", new string('!', 8192)));
            File.WriteAllBytes(Path.Combine(root, "secrets.zst"), CreateZstandardBytes(content));

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxTargetBytes: content.Length - 1,
                maxArchiveDepth: 1));

            Assert.IsEmpty(files);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies zstandard expansion is bounded by the archive compression-ratio limit.
    /// </summary>
    [TestMethod]
    public void EnumerateHonorsZstandardCompressionRatioLimit()
    {
        string root = CreateTempDirectory();
        try
        {
            byte[] content = Encoding.UTF8.GetBytes(string.Concat("token-12345\n", new string('!', 8192)));
            File.WriteAllBytes(Path.Combine(root, "secrets.zst"), CreateZstandardBytes(content));
            var warnings = new List<string>();

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                root,
                maxArchiveDepth: 1,
                warningSink: warnings.Add,
                maxArchiveCompressionRatio: 1));

            Assert.IsEmpty(files);
            Assert.HasCount(1, warnings);
            Assert.Contains("archive compression ratio limit reached while reading secrets.zst", warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that archive enumeration stops when cancellation is requested.
    /// </summary>
    [TestMethod]
    public void EnumerateStopsArchiveReadWhenCancellationIsRequested()
    {
        string root = CreateTempDirectory();
        try
        {
            string archivePath = Path.Combine(root, "secrets.zip");
            WriteZipFile(archivePath, ("secret.txt", "token-12345"));
            var warnings = new List<string>();
            int checks = 0;

            IReadOnlyList<SourceFile> files = DirectorySource.Enumerate(new DirectoryScanOptions(
                archivePath,
                maxArchiveDepth: 1,
                warningSink: warnings.Add,
                isCancellationRequested: () => ++checks > 3));

            Assert.IsEmpty(files);
            Assert.HasCount(1, warnings);
            Assert.Contains("archive read stopped because cancellation was requested while reading secrets.zip", warnings[0]);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static string CreateTempDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "picket-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static string GetExpectedResolvedPath(string path)
    {
        return UnixSymbolicLink.TryCanonicalizeExistingPath(path, out string canonicalPath)
            ? canonicalPath
            : Path.GetFullPath(path);
    }

    private static void WriteZipFile(string path, params (string Name, string Content)[] entries)
    {
        File.WriteAllBytes(path, CreateZipBytes([.. entries.Select(entry => (entry.Name, Encoding.UTF8.GetBytes(entry.Content)))]));
    }

    private static void WriteCompressedZipFile(string path, params (string Name, string Content)[] entries)
    {
        File.WriteAllBytes(path, CreateZipBytes(CompressionLevel.SmallestSize, [.. entries.Select(entry => (entry.Name, Encoding.UTF8.GetBytes(entry.Content)))]));
    }

    private static byte[] CreateZipBytes(params (string Name, byte[] Content)[] entries)
    {
        return CreateZipBytes(CompressionLevel.NoCompression, entries);
    }

    private static byte[] CreateZipBytes(CompressionLevel compressionLevel, params (string Name, byte[] Content)[] entries)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, byte[] content) in entries)
            {
                ZipArchiveEntry entry = archive.CreateEntry(name, compressionLevel);
                using Stream entryStream = entry.Open();
                entryStream.Write(content);
            }
        }

        return stream.ToArray();
    }

    private static byte[] CreateZstandardBytes(byte[] content)
    {
        using var stream = new MemoryStream();
        using (var compressionStream = new CompressionStream(stream, leaveOpen: true))
        {
            compressionStream.Write(content);
        }

        return stream.ToArray();
    }

    private static void OverwriteZipUncompressedSizes(byte[] archive, int uncompressedSize)
    {
        for (int i = 0; i <= archive.Length - 4; i++)
        {
            if (archive[i] == 0x50
                && archive[i + 1] == 0x4b
                && archive[i + 2] == 0x03
                && archive[i + 3] == 0x04)
            {
                WriteUInt32LittleEndian(archive.AsSpan(i + 22, 4), uncompressedSize);
            }
            else if (archive[i] == 0x50
                && archive[i + 1] == 0x4b
                && archive[i + 2] == 0x01
                && archive[i + 3] == 0x02)
            {
                WriteUInt32LittleEndian(archive.AsSpan(i + 24, 4), uncompressedSize);
            }
        }
    }

    private static void OverwriteZipCrc32(byte[] archive, string entryName, uint crc32)
    {
        OverwriteZipEntryField(archive, entryName, fieldOffsetFromCrc32: 0, crc32);
    }

    private static void OverwriteZipUncompressedSize(byte[] archive, string entryName, uint uncompressedSize)
    {
        // The compressed and uncompressed sizes follow the CRC-32 in both local and central directory headers.
        OverwriteZipEntryField(archive, entryName, fieldOffsetFromCrc32: 8, uncompressedSize);
    }

    private static void OverwriteZipEntryField(byte[] archive, string entryName, int fieldOffsetFromCrc32, uint value)
    {
        byte[] name = Encoding.UTF8.GetBytes(entryName);
        for (int i = 0; i <= archive.Length - 4; i++)
        {
            if (archive[i] != 0x50 || archive[i + 1] != 0x4b)
            {
                continue;
            }

            // Local file headers keep the CRC at offset 14 and the name at 30; central directory headers keep the
            // CRC at offset 16 and the name at 46. Both name lengths are little-endian 16-bit values.
            int crcOffset;
            int nameLengthOffset;
            int nameOffset;
            if (archive[i + 2] == 0x03 && archive[i + 3] == 0x04)
            {
                (crcOffset, nameLengthOffset, nameOffset) = (14, 26, 30);
            }
            else if (archive[i + 2] == 0x01 && archive[i + 3] == 0x02)
            {
                (crcOffset, nameLengthOffset, nameOffset) = (16, 28, 46);
            }
            else
            {
                continue;
            }

            int nameLength = archive[i + nameLengthOffset] | (archive[i + nameLengthOffset + 1] << 8);
            if (archive.AsSpan(i + nameOffset, nameLength).SequenceEqual(name))
            {
                WriteUInt32LittleEndian(archive.AsSpan(i + crcOffset + fieldOffsetFromCrc32, 4), unchecked((int)value));
            }
        }
    }

    private static string FormatCrc32(ReadOnlySpan<byte> content)
    {
        return Crc32.HashToUInt32(content).ToString("x8", CultureInfo.InvariantCulture);
    }

    private static void WriteUInt32LittleEndian(Span<byte> destination, int value)
    {
        destination[0] = (byte)value;
        destination[1] = (byte)(value >> 8);
        destination[2] = (byte)(value >> 16);
        destination[3] = (byte)(value >> 24);
    }
}
