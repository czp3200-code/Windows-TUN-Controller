using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Binds a signed evidence manifest to independently retrieved GitHub Actions
/// workflow-run, job, and artifact API responses. JSON must come from authenticated
/// GitHub API retrieval; parsing caller-authored JSON does not establish provenance.
/// </summary>
public static class GitHubActionsEvidenceVerifier
{
    public static bool Verify(
        ReadOnlySpan<byte> signedArtifact,
        ReadOnlySpan<byte> downloadedArtifactArchive,
        string signedArtifactEntryPath,
        string workflowRunJson,
        string jobJson,
        string artifactJson,
        SignedEvidenceManifest manifest,
        ITrustedEvidenceKeyResolver trustedKeys,
        string expectedRepository,
        long expectedRepositoryId,
        long expectedWorkflowId,
        string expectedWorkflowPath,
        string expectedWorkflowRevision,
        string expectedEvent)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(trustedKeys);
        ArgumentException.ThrowIfNullOrWhiteSpace(signedArtifactEntryPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedRepository);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowRevision);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedEvent);
        if (expectedRepositoryId <= 0 || expectedWorkflowId <= 0)
        {
            return false;
        }

        try
        {
            using var run = JsonDocument.Parse(workflowRunJson);
            using var job = JsonDocument.Parse(jobJson);
            using var artifact = JsonDocument.Parse(artifactJson);

            var runRoot = run.RootElement;
            var jobRoot = job.RootElement;
            var artifactRoot = artifact.RootElement;
            var runId = RequiredInt64(runRoot, "id");
            var runAttempt = RequiredInt32(runRoot, "run_attempt");
            var workflowId = RequiredInt64(runRoot, "workflow_id");
            var repositoryObject = RequiredObject(runRoot, "repository");
            var repository = RequiredString(repositoryObject, "full_name");
            var repositoryId = RequiredInt64(repositoryObject, "id");
            var headRepositoryId = RequiredInt64(RequiredObject(runRoot, "head_repository"), "id");
            var commitSha = RequiredString(runRoot, "head_sha");
            var workflowPath = RequiredString(runRoot, "path");
            var eventName = RequiredString(runRoot, "event");

            if (!string.Equals(RequiredString(runRoot, "status"), "completed", StringComparison.Ordinal) ||
                !string.Equals(RequiredString(runRoot, "conclusion"), "success", StringComparison.Ordinal) ||
                !string.Equals(repository, expectedRepository, StringComparison.Ordinal) ||
                repositoryId != expectedRepositoryId ||
                workflowId != expectedWorkflowId ||
                !string.Equals(workflowPath, expectedWorkflowPath, StringComparison.Ordinal) ||
                !string.Equals(eventName, expectedEvent, StringComparison.Ordinal))
            {
                return false;
            }

            if (RequiredInt64(jobRoot, "run_id") != runId ||
                RequiredInt32(jobRoot, "run_attempt") != runAttempt ||
                !string.Equals(RequiredString(jobRoot, "status"), "completed", StringComparison.Ordinal) ||
                !string.Equals(RequiredString(jobRoot, "conclusion"), "success", StringComparison.Ordinal) ||
                !string.Equals(RequiredString(jobRoot, "name"), manifest.JobIdentity, StringComparison.Ordinal) ||
                !RequiredStringArrayContains(jobRoot, "labels", manifest.RunnerIdentity))
            {
                return false;
            }

            var artifactRun = RequiredObject(artifactRoot, "workflow_run");
            if (RequiredInt64(artifactRoot, "id") <= 0 ||
                !string.Equals(RequiredString(artifactRoot, "name"), manifest.ArtifactName, StringComparison.Ordinal) ||
                RequiredBoolean(artifactRoot, "expired") ||
                RequiredInt64(artifactRun, "id") != runId ||
                RequiredInt64(artifactRun, "repository_id") != expectedRepositoryId ||
                RequiredInt64(artifactRun, "head_repository_id") != headRepositoryId ||
                !string.Equals(RequiredString(artifactRun, "head_sha"), commitSha, StringComparison.Ordinal))
            {
                return false;
            }

            if (!ArchiveContainsExactEntry(downloadedArtifactArchive, signedArtifactEntryPath, signedArtifact))
            {
                return false;
            }

            var reportedDigest = RequiredString(artifactRoot, "digest");
            var actualDigest = "sha256:" + Convert.ToHexString(SHA256.HashData(downloadedArtifactArchive)).ToLowerInvariant();
            if (!string.Equals(reportedDigest, actualDigest, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return manifest.VerifyForExpectedRun(
                signedArtifact,
                trustedKeys,
                expectedRepository,
                commitSha,
                expectedWorkflowPath,
                expectedWorkflowRevision,
                runId,
                runAttempt,
                RequiredString(jobRoot, "name"),
                RequiredString(artifactRoot, "name"));
        }
        catch (Exception exception) when (
            exception is JsonException or InvalidOperationException or FormatException or
            KeyNotFoundException or ArgumentException or OverflowException or IOException or InvalidDataException)
        {
            return false;
        }
    }

    private static bool ArchiveContainsExactEntry(
        ReadOnlySpan<byte> archiveBytes,
        string entryPath,
        ReadOnlySpan<byte> expectedContent)
    {
        using var archiveStream = new MemoryStream(archiveBytes.ToArray(), writable: false);
        using var archive = new ZipArchive(archiveStream, ZipArchiveMode.Read, leaveOpen: false);
        ZipArchiveEntry? matchedEntry = null;
        foreach (var entry in archive.Entries)
        {
            if (!string.Equals(entry.FullName, entryPath, StringComparison.Ordinal))
            {
                continue;
            }

            if (matchedEntry is not null || entry.Length != expectedContent.Length)
            {
                return false;
            }

            matchedEntry = entry;
        }

        if (matchedEntry is null)
        {
            return false;
        }

        using var entryStream = matchedEntry.Open();
        using var contentStream = new MemoryStream();
        entryStream.CopyTo(contentStream);
        return CryptographicOperations.FixedTimeEquals(contentStream.ToArray(), expectedContent);
    }

    private static JsonElement RequiredObject(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException($"Missing or invalid object: {name}");
        }

        return value;
    }

    private static string RequiredString(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            throw new JsonException($"Missing or invalid string: {name}");
        }

        return value.GetString() ?? throw new JsonException($"Null string: {name}");
    }

    private static long RequiredInt64(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value) || !value.TryGetInt64(out var result))
        {
            throw new JsonException($"Missing or invalid integer: {name}");
        }

        return result;
    }

    private static int RequiredInt32(JsonElement element, string name)
    {
        var result = RequiredInt64(element, name);
        return checked((int)result);
    }

    private static bool RequiredStringArrayContains(JsonElement element, string name, string expected)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Array)
        {
            throw new JsonException($"Missing or invalid string array: {name}");
        }

        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                throw new JsonException($"Invalid item in string array: {name}");
            }

            if (string.Equals(item.GetString(), expected, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool RequiredBoolean(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value) ||
            value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new JsonException($"Missing or invalid boolean: {name}");
        }

        return value.GetBoolean();
    }
}
