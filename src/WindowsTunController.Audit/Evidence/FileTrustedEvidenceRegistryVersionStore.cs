using System.Globalization;
using System.Text;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// A persistent local compare-and-swap store for the trusted registry version floor.
/// File contents are flushed before atomic replacement; this does not guarantee that
/// the containing directory entry survives sudden power loss on every filesystem.
/// File locking is supported on Windows and Linux; macOS is explicitly unsupported.
/// The containing directory must be provisioned with verifier-only write access.
/// This store detects missing/corrupt state and serializes cooperating processes, but
/// a local file alone cannot prevent an administrator or storage-layer attacker from
/// restoring an older copy. Use an independently protected monotonic anchor when that
/// threat is in scope.
/// </summary>
public sealed class FileTrustedEvidenceRegistryVersionStore : ITrustedEvidenceRegistryVersionStore
{
    private const long LockLength = 1;
    private readonly string _statePath;
    private readonly string _lockPath;

    public FileTrustedEvidenceRegistryVersionStore(string statePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(statePath);
        _statePath = Path.GetFullPath(statePath);
        _lockPath = _statePath + ".lock";
    }

    /// <summary>
    /// Explicit first-time provisioning. This never repairs or resets existing state.
    /// The caller is responsible for securing the parent directory before provisioning.
    /// </summary>
    public static void Provision(string statePath, long initialVersion = 0)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(statePath);
        if (initialVersion < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(initialVersion));
        }

        var fullPath = Path.GetFullPath(statePath);
        var directory = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory))
        {
            throw new DirectoryNotFoundException("The verifier state directory must already exist and be secured.");
        }

        using var stream = new FileStream(fullPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        var bytes = Encoding.ASCII.GetBytes(initialVersion.ToString(CultureInfo.InvariantCulture) + "\n");
        stream.Write(bytes);
        stream.Flush(flushToDisk: true);
    }

    public long ReadCurrentVersion()
    {
        using var gate = AcquireLock();
        return ReadState();
    }

    public bool TryAdvance(long expectedVersion, long newVersion)
    {
        if (expectedVersion < 0 || newVersion <= expectedVersion)
        {
            return false;
        }

        using var gate = AcquireLock();
        var current = ReadState();
        if (current != expectedVersion)
        {
            return false;
        }

        WriteStateAtomically(newVersion);
        return true;
    }

    private FileStream AcquireLock()
    {
        if (OperatingSystem.IsMacOS())
        {
            throw new PlatformNotSupportedException(
                "The local trusted registry version store requires file locking, which is not supported on macOS.");
        }

        var stream = new FileStream(_lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
        try
        {
            stream.Lock(0, LockLength);
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private long ReadState()
    {
        using var stream = new FileStream(_statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var reader = new StreamReader(stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false);
        var value = reader.ReadToEnd();
        if (!value.EndsWith("\n", StringComparison.Ordinal) ||
            value.Count(character => character == '\n') != 1 ||
            !long.TryParse(value.AsSpan(0, value.Length - 1), NumberStyles.None, CultureInfo.InvariantCulture, out var version) ||
            version < 0)
        {
            throw new InvalidDataException("Verifier registry version state is missing, malformed, or invalid.");
        }

        return version;
    }

    private void WriteStateAtomically(long version)
    {
        var directory = Path.GetDirectoryName(_statePath)
            ?? throw new InvalidOperationException("Verifier state path has no parent directory.");
        var temporaryPath = Path.Combine(directory, $".{Path.GetFileName(_statePath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            var bytes = Encoding.ASCII.GetBytes(version.ToString(CultureInfo.InvariantCulture) + "\n");
            using (var stream = new FileStream(
                temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 4096, options: FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, _statePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }
}
