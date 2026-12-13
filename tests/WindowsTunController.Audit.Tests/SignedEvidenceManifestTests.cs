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
