using System.Security.Cryptography;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Evidence;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class SignedEvidenceManifestTests
{
    private static readonly byte[] Artifact = Encoding.UTF8.GetBytes(
        "{\"type\":\"baseline\",\"schemaVersion\":1}");

    [TestMethod]
    public void Verifies_exact_artifact_and_signed_workflow_provenance()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);

        Assert.IsTrue(manifest.Verify(Artifact, key));
    }

    [TestMethod]
    public void Requires_expected_repository_commit_and_workflow_provenance()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);

        Assert.IsTrue(manifest.VerifyForExpectedProvenance(
            Artifact, key, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40)));

        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, key, "attacker/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40)));
        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, key, "owner/repo", new string('c', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40)));
        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, key, "owner/repo", new string('a', 40),
            ".github/workflows/untrusted.yml", new string('b', 40)));
        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, key, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('d', 40)));
    }

    [TestMethod]
    public void Rejects_artifact_byte_tampering()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var tampered = Artifact.ToArray();
        tampered[0] ^= 0x01;

        Assert.IsFalse(manifest.Verify(tampered, key));
    }

    [TestMethod]
    public void Rejects_signed_metadata_tampering()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key) with { RunId = 9002 };

        Assert.IsFalse(manifest.Verify(Artifact, key));
    }

    [TestMethod]
    public void Rejects_a_signature_from_an_untrusted_key()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(signer);

        Assert.IsFalse(manifest.Verify(Artifact, otherKey));
    }

    [TestMethod]
    public void Rejects_malformed_signature_encoding()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key) with { SignatureBase64 = "not-base64" };

        Assert.IsFalse(manifest.Verify(Artifact, key));
    }

    [TestMethod]
    public void Rejects_invalid_collection_interval_at_creation()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var started = DateTimeOffset.Parse("2026-12-13T10:00:00Z");
        var ended = started.AddSeconds(-1);

        Assert.ThrowsException<ArgumentException>(() => SignedEvidenceManifest.Create(
            Artifact, "owner/repo", new string('a', 40), ".github/workflows/audit-ci.yml",
            new string('b', 40), 9001, 1, "build-and-test / windows-latest",
            "windows-2025", "evidence.zip", started, ended, "test-key", key));
    }

    [TestMethod]
    public void Rejects_non_256_bit_signing_keys()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var started = DateTimeOffset.Parse("2026-12-13T10:00:00Z");

        Assert.ThrowsException<ArgumentException>(() => SignedEvidenceManifest.Create(
            Artifact, "owner/repo", new string('a', 40), ".github/workflows/audit-ci.yml",
            new string('b', 40), 9001, 1, "build-and-test / windows-latest",
            "windows-2025", "evidence.zip", started, started.AddSeconds(1), "test-key", key));
    }

    [TestMethod]
    public void Rejects_mutation_of_every_signed_provenance_field()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var mutations = new[]
        {
            manifest with { SchemaVersion = 2 },
            manifest with { Repository = "attacker/repo" },
            manifest with { CommitSha = new string('c', 40) },
            manifest with { WorkflowPath = ".github/workflows/untrusted.yml" },
            manifest with { WorkflowRevision = new string('d', 40) },
            manifest with { RunId = manifest.RunId + 1 },
            manifest with { RunAttempt = manifest.RunAttempt + 1 },
            manifest with { JobIdentity = "untrusted-job" },
            manifest with { RunnerIdentity = "untrusted-runner" },
            manifest with { ArtifactName = "replacement.zip" },
            manifest with { ArtifactLength = manifest.ArtifactLength + 1 },
            manifest with { ArtifactSha256 = new string('0', 64) },
            manifest with { CollectionStartedAtUtc = manifest.CollectionStartedAtUtc.AddTicks(1) },
            manifest with { CollectionEndedAtUtc = manifest.CollectionEndedAtUtc.AddTicks(1) },
            manifest with { KeyId = "different-key" }
        };

        foreach (var mutation in mutations)
        {
            Assert.IsFalse(mutation.Verify(Artifact, key), $"Accepted mutated manifest: {mutation}");
        }
    }

    [TestMethod]
    public void Rejects_null_or_malformed_deserialized_metadata_without_throwing()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var invalidManifests = new[]
        {
            manifest with { Repository = null! },
            manifest with { CommitSha = null! },
            manifest with { WorkflowPath = null! },
            manifest with { WorkflowRevision = null! },
            manifest with { JobIdentity = null! },
            manifest with { RunnerIdentity = null! },
            manifest with { ArtifactName = null! },
            manifest with { ArtifactSha256 = "not-a-digest" },
            manifest with { KeyId = null! },
            manifest with { SignatureBase64 = null! }
        };

        foreach (var invalidManifest in invalidManifests)
        {
            Assert.IsFalse(invalidManifest.Verify(Artifact, key));
        }
    }

    [TestMethod]
    public void Rejects_truncated_and_extended_artifact_bytes()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);

        Assert.IsFalse(manifest.Verify(Artifact.AsSpan(1), key));
        Assert.IsFalse(manifest.Verify(Artifact.Concat(new byte[] { 0x00 }).ToArray(), key));
    }

    [TestMethod]
    public void Verifies_manifest_through_verifier_controlled_key_registry()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var registry = CreateRegistry("test-key", key);

        Assert.IsTrue(manifest.Verify(Artifact, registry));
    }

    [TestMethod]
    public void Rejects_unknown_key_identifier_in_trusted_registry()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key) with { KeyId = "unregistered-key" };
        var registry = CreateRegistry("test-key", key);

        Assert.IsFalse(manifest.Verify(Artifact, registry));
    }

    [TestMethod]
    public void Rejects_public_key_replacement_for_existing_key_identifier()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var replacement = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(signer);
        var registry = CreateRegistry("test-key", replacement);

        Assert.IsFalse(manifest.Verify(Artifact, registry));
    }

    [TestMethod]
    public void Rejects_registry_key_whose_spki_does_not_match_pinned_fingerprint()
    {
        using var pinned = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var substituted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pinnedFingerprint = Convert.ToHexString(SHA256.HashData(pinned.ExportSubjectPublicKeyInfo()));
        var substitutedSpki = Convert.ToBase64String(substituted.ExportSubjectPublicKeyInfo());

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey("test-key", substitutedSpki, pinnedFingerprint)
            }));
    }

    [TestMethod]
    public void Rejects_duplicate_key_identifiers_in_trusted_registry()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        var fingerprint = Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(spki)));
        var duplicateEntries = new[]
        {
            new TrustedEvidencePublicKey("test-key", spki, fingerprint),
            new TrustedEvidencePublicKey("test-key", spki, fingerprint)
        };

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(duplicateEntries));
    }

    [TestMethod]
    public void Rejects_malformed_registry_fingerprints()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = key.ExportSubjectPublicKeyInfo();

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey("test-key", Convert.ToBase64String(spki), "not-a-sha256")
            }));
    }

    [TestMethod]
    public void Rejects_key_identifiers_with_surrounding_whitespace()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = key.ExportSubjectPublicKeyInfo();
        var fingerprint = Convert.ToHexString(SHA256.HashData(spki));

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey(" test-key ", Convert.ToBase64String(spki), fingerprint)
            }));
    }

    [TestMethod]
    public void Rejects_non_p256_keys_in_trusted_registry()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var spki = key.ExportSubjectPublicKeyInfo();
        var fingerprint = Convert.ToHexString(SHA256.HashData(spki));

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey("test-key", Convert.ToBase64String(spki), fingerprint)
            }));
    }

    [TestMethod]
    public void Rejects_subject_public_key_info_with_trailing_bytes()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = key.ExportSubjectPublicKeyInfo().Concat(new byte[] { 0x00 }).ToArray();
        var fingerprint = Convert.ToHexString(SHA256.HashData(spki));

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey("test-key", Convert.ToBase64String(spki), fingerprint)
            }));
    }

    [TestMethod]
    public void Loads_registry_only_when_signed_by_independently_trusted_root()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongRoot = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateSignedRegistry(4, evidenceKey, root);

        var registry = envelope.VerifyAndLoad(root, minimumAcceptedVersion: 3);
        var manifest = CreateManifest(evidenceKey);
        Assert.IsTrue(manifest.Verify(Artifact, registry));
        Assert.ThrowsException<CryptographicException>(
            () => envelope.VerifyAndLoad(wrongRoot, minimumAcceptedVersion: 3));
    }

    [TestMethod]
    public void Rejects_registry_rollback_to_or_below_persisted_version_floor()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateSignedRegistry(7, evidenceKey, root);

        Assert.ThrowsException<CryptographicException>(
            () => envelope.VerifyAndLoad(root, minimumAcceptedVersion: 7));
        Assert.ThrowsException<CryptographicException>(
            () => envelope.VerifyAndLoad(root, minimumAcceptedVersion: 8));
    }

    [TestMethod]
    public void Rejects_registry_metadata_tampering()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateSignedRegistry(5, evidenceKey, root) with { Version = 6 };

        Assert.ThrowsException<CryptographicException>(
            () => envelope.VerifyAndLoad(root, minimumAcceptedVersion: 4));
    }

    [TestMethod]
    public void Rejects_revoked_key_remaining_in_active_registry()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = CreatePublicKey("test-key", evidenceKey);
        var envelope = SignedTrustedEvidenceKeyRegistry.Create(
            5,
            new[] { publicKey },
            new[] { "test-key" },
            root);

        Assert.ThrowsException<CryptographicException>(
            () => envelope.VerifyAndLoad(root, minimumAcceptedVersion: 4));
    }

    [TestMethod]
    public void Rejects_registry_signed_by_non_p256_root()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.ThrowsException<ArgumentException>(
            () => CreateSignedRegistry(2, evidenceKey, root));
    }

    private static SignedTrustedEvidenceKeyRegistry CreateSignedRegistry(
        long version,
        ECDsa evidenceKey,
        ECDsa root)
    {
        return SignedTrustedEvidenceKeyRegistry.Create(
            version,
            new[] { CreatePublicKey("test-key", evidenceKey) },
            Array.Empty<string>(),
            root);
    }

    private static TrustedEvidencePublicKey CreatePublicKey(string keyId, ECDsa key)
    {
        var spki = key.ExportSubjectPublicKeyInfo();
        return new TrustedEvidencePublicKey(
            keyId,
            Convert.ToBase64String(spki),
            Convert.ToHexString(SHA256.HashData(spki)));
    }

    private static TrustedEvidenceKeyRegistry CreateRegistry(string keyId, ECDsa key)
    {
        var spki = key.ExportSubjectPublicKeyInfo();
        return new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey(
                    keyId,
                    Convert.ToBase64String(spki),
                    Convert.ToHexString(SHA256.HashData(spki)))
            });
    }

    private static SignedEvidenceManifest CreateManifest(ECDsa key)
    {
        var started = DateTimeOffset.Parse("2026-12-13T10:00:00Z");
        return SignedEvidenceManifest.Create(
            Artifact,
            "owner/repo",
            new string('a', 40),
            ".github/workflows/audit-ci.yml",
            new string('b', 40),
            9001,
            1,
            "build-and-test / windows-latest",
            "windows-2025",
            "evidence.zip",
            started,
            started.AddSeconds(2),
            "test-key",
            key);
    }
}
