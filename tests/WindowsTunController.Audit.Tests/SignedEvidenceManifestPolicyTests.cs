using System.Security.Cryptography;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Evidence;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class SignedEvidenceManifestPolicyTests
{
    private static readonly byte[] Artifact = Encoding.UTF8.GetBytes(
        "{\"type\":\"baseline\",\"schemaVersion\":1}");

    [TestMethod]
    public void Requires_independently_expected_run_id_and_attempt()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var registry = CreateRegistry(key);

        Assert.IsTrue(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40), 9001, 1));

        Assert.IsFalse(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40), 9002, 1));

        Assert.IsFalse(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40), 9001, 2));
    }

    [TestMethod]
    public void Rejects_non_positive_expected_run_identity()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var registry = CreateRegistry(key);

        Assert.ThrowsException<ArgumentOutOfRangeException>(() =>
            manifest.VerifyForExpectedRun(
                Artifact, registry, "owner/repo", new string('a', 40),
                ".github/workflows/audit-ci.yml", new string('b', 40), 0, 1));

        Assert.ThrowsException<ArgumentOutOfRangeException>(() =>
            manifest.VerifyForExpectedRun(
                Artifact, registry, "owner/repo", new string('a', 40),
                ".github/workflows/audit-ci.yml", new string('b', 40), 9001, 0));
    }

    private static TrustedEvidenceKeyRegistry CreateRegistry(ECDsa key)
    {
        var spki = key.ExportSubjectPublicKeyInfo();
        return new TrustedEvidenceKeyRegistry(new[]
        {
            new TrustedEvidencePublicKey(
                "test-key",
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
