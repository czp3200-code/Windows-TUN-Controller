using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Numerics;
using System.Text;
using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Evidence;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class SignedEvidenceManifestTests
{
    private static readonly byte[] Artifact = Encoding.UTF8.GetBytes(
        "{\"type\":\"baseline\",\"schemaVersion\":1}");

    [TestMethod]
    public void Protocol_v1_history_hash_matches_the_normative_genesis_and_chain_vectors()
    {
        var genesis = EvidenceRevocationProviderProtocolV1.ComputeGenesisHash(
            "provider.test",
            "repo:owner/name");
        var eventDigest = Convert.FromHexString(
            "B12F4CAC201E8C86712A2F3701A0E450C1BB12CE5254E4531E7709A277918CAB");
        var next = EvidenceRevocationProviderProtocolV1.ComputeHistoryHash(
            Convert.ToHexString(genesis).ToLowerInvariant(),
            eventDigest);

        Assert.AreEqual(
            "64F208D1C2328FC862D1A9EDA0BFABF06A313847CA5C5F3E6B56BF2F992A57BE",
            Convert.ToHexString(genesis));
        Assert.AreEqual(
            "E5F035FA7D9C2C5F5B3823C318C3AAA0A9810DB8EEEB8E60DB2BF3F9D8813B86",
            Convert.ToHexString(next));
    }

    [TestMethod]
    public void Protocol_v1_request_digest_matches_the_normative_idempotency_vector()
    {
        var value = new EvidenceRevocationRequestV1(
            "provider.test",
            "repo:owner/name",
            "00112233445566778899aabbccddeeff",
            "key-2026-a",
            "compromise",
            7,
            new string('1', 64),
            "ffeeddccbbaa99887766554433221100",
            new[] { "ticket:123", "approval:abc" });

        var digest = EvidenceRevocationProviderProtocolV1.ComputeRequestDigest(value);
        var reordered = EvidenceRevocationProviderProtocolV1.ComputeRequestDigest(
            value with { AuthorizationReferences = new[] { "approval:abc", "ticket:123" } });

        Assert.AreEqual(
            "98F3A73FA6D42DAB2845CEDB944EDEC36C8A4E85C85D535631DD5C63D1D4C098",
            Convert.ToHexString(digest));
        CollectionAssert.AreEqual(digest, reordered);
    }

    [TestMethod]
    public void Protocol_v1_request_digest_rejects_duplicate_authorization_references()
    {
        var value = new EvidenceRevocationRequestV1(
            "provider.test",
            "repo:owner/name",
            "00112233445566778899aabbccddeeff",
            "key-2026-a",
            "compromise",
            7,
            new string('1', 64),
            "ffeeddccbbaa99887766554433221100",
            new[] { "approval:abc", "approval:abc" });

        Assert.ThrowsException<ArgumentException>(() =>
            EvidenceRevocationProviderProtocolV1.ComputeRequestDigest(value));
    }

    [TestMethod]
    public void Protocol_v1_event_digest_matches_the_normative_cross_language_vector()
    {
        var value = new EvidenceRevocationEventV1(
            "provider.test",
            "repo:owner/name",
            "00112233445566778899aabbccddeeff",
            "key-2026-a",
            "compromise",
            "spiffe://example.test/workload/revoker",
            7,
            new string('1', 64),
            1797249600000,
            8);

        var digest = EvidenceRevocationProviderProtocolV1.ComputeEventDigest(value);

        Assert.AreEqual(
            "B12F4CAC201E8C86712A2F3701A0E450C1BB12CE5254E4531E7709A277918CAB",
            Convert.ToHexString(digest));
    }

    [TestMethod]
    public void Protocol_v1_event_digest_rejects_noncanonical_operation_and_checkpoint_fields()
    {
        var valid = new EvidenceRevocationEventV1(
            "provider.test",
            "repo:owner/name",
            "00112233445566778899aabbccddeeff",
            "key-2026-a",
            "compromise",
            "spiffe://example.test/workload/revoker",
            7,
            new string('1', 64),
            1797249600000,
            8);

        Assert.ThrowsException<ArgumentException>(() =>
            EvidenceRevocationProviderProtocolV1.ComputeEventDigest(valid with { OperationId = "ABCDEF0123456789ABCDEF0123456789" }));
        Assert.ThrowsException<ArgumentException>(() =>
            EvidenceRevocationProviderProtocolV1.ComputeEventDigest(valid with { ExpectedHistoryHash = new string('A', 64) }));
        Assert.ThrowsException<ArgumentOutOfRangeException>(() =>
            EvidenceRevocationProviderProtocolV1.ComputeEventDigest(valid with { EventSequence = 9 }));
        Assert.ThrowsException<ArgumentException>(() =>
            EvidenceRevocationProviderProtocolV1.ComputeEventDigest(valid with { ProviderId = "provider.\u00e9" }));
    }

    [TestMethod]
    public void Provider_checkpoint_signature_is_pinned_fresh_scoped_and_revocation_aware()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var unsigned = new EvidenceRevocationCheckpointV1(
            1, "provider.test", "repo:owner/name", 7, new string('1', 64),
            "checkpoint-7", now.AddSeconds(-5).ToUnixTimeMilliseconds(),
            now.AddMinutes(5).ToUnixTimeMilliseconds(), "provider-key-1", string.Empty);
        var signature = SignLowS(signer,
            EvidenceRevocationProviderProtocolV1.CreateCheckpointSignaturePayload(unsigned));
        var checkpoint = unsigned with { Signature = Convert.ToBase64String(signature) };
        var trust = new EvidenceRevocationProviderTrustV1(
            "provider.test",
            new Dictionary<string, byte[]> { ["provider-key-1"] = signer.ExportSubjectPublicKeyInfo() });

        Assert.IsTrue(trust.VerifyCheckpoint(
            checkpoint, "repo:owner/name", now, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10)));
        Assert.IsFalse(trust.VerifyCheckpoint(
            checkpoint with { ScopeId = "repo:attacker/other" },
            "repo:owner/name", now, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10)));
        Assert.IsFalse(trust.VerifyCheckpoint(
            checkpoint with { ProviderId = "attacker.provider" },
            "repo:owner/name", now, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10)));
        Assert.IsFalse(trust.VerifyCheckpoint(
            checkpoint with { HistoryHash = new string('2', 64) },
            "repo:owner/name", now, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10)));
        Assert.IsFalse(trust.VerifyCheckpoint(
            checkpoint with { Signature = Convert.ToBase64String(new byte[64]) },
            "repo:owner/name", now, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10)));

        var expired = unsigned with
        {
            IssuedAtUnixMs = now.AddMinutes(-2).ToUnixTimeMilliseconds(),
            ExpiresAtUnixMs = now.AddMinutes(-1).ToUnixTimeMilliseconds()
        };
        expired = expired with
        {
            Signature = Convert.ToBase64String(SignLowS(
                signer, EvidenceRevocationProviderProtocolV1.CreateCheckpointSignaturePayload(expired)))
        };
        Assert.IsFalse(trust.VerifyCheckpoint(
            expired, "repo:owner/name", now, TimeSpan.Zero, TimeSpan.FromMinutes(5)));

        var revokedTrust = new EvidenceRevocationProviderTrustV1(
            "provider.test",
            new Dictionary<string, byte[]> { ["provider-key-1"] = signer.ExportSubjectPublicKeyInfo() },
            new[] { "provider-key-1" });
        Assert.IsFalse(revokedTrust.VerifyCheckpoint(
            checkpoint, "repo:owner/name", now, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10)));
    }

    [TestMethod]
    public void Provider_receipt_signature_binds_operation_checkpoint_event_and_key_status()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        const string providerId = "provider.test";
        const string scopeId = "repo:owner/name";
        const string operationId = "00112233445566778899aabbccddeeff";
        var priorHash = Convert.ToHexString(
            EvidenceRevocationProviderProtocolV1.ComputeGenesisHash(providerId, scopeId)).ToLowerInvariant();
        var eventDigest = "b12f4cac201e8c86712a2f3701a0e450c1bb12ce5254e4531e7709a277918cab";
        var resultHash = Convert.ToHexString(
            EvidenceRevocationProviderProtocolV1.ComputeHistoryHash(
                priorHash, Convert.FromHexString(eventDigest))).ToLowerInvariant();
        var unsigned = new EvidenceRevocationReceiptV1(
            1, providerId, scopeId, operationId, eventDigest, 0, priorHash, 1,
            resultHash, "event-1", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            "policy-v1", "decision-1", "provider-key-1", string.Empty);
        var signature = SignLowS(signer,
            EvidenceRevocationProviderProtocolV1.CreateReceiptSignaturePayload(unsigned));
        var receipt = unsigned with { Signature = Convert.ToBase64String(signature) };
        var publicKey = signer.ExportSubjectPublicKeyInfo();
        var trust = new EvidenceRevocationProviderTrustV1(
            providerId, new Dictionary<string, byte[]> { ["provider-key-1"] = publicKey });

        Assert.IsTrue(trust.VerifyReceipt(receipt, scopeId, operationId, 0, priorHash));
        Assert.IsFalse(trust.VerifyReceipt(
            receipt with { ResultHistoryHash = new string('2', 64) },
            scopeId, operationId, 0, priorHash));
        Assert.IsFalse(trust.VerifyReceipt(
            receipt with { OperationId = "ffeeddccbbaa99887766554433221100" },
            scopeId, operationId, 0, priorHash));
        Assert.IsFalse(trust.VerifyReceipt(
            receipt with { ProviderId = "attacker.provider" },
            scopeId, operationId, 0, priorHash));
        Assert.IsFalse(trust.VerifyReceipt(
            receipt with { Signature = Convert.ToBase64String(new byte[64]) },
            scopeId, operationId, 0, priorHash));

        var revokedTrust = new EvidenceRevocationProviderTrustV1(
            providerId, new Dictionary<string, byte[]> { ["provider-key-1"] = publicKey },
            new[] { "provider-key-1" });
        Assert.IsFalse(revokedTrust.VerifyReceipt(receipt, scopeId, operationId, 0, priorHash));
    }

    private static byte[] SignLowS(ECDsa signer, byte[] payload)
    {
        var signature = signer.SignData(
            payload, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var order = new BigInteger(
            Convert.FromHexString("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
            isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
        if (s > order / 2)
        {
            s = order - s;
            var encoded = s.ToByteArray(isUnsigned: true, isBigEndian: true);
            Array.Clear(signature, 32, 32);
            encoded.CopyTo(signature, 64 - encoded.Length);
        }

        return signature;
    }

    [TestMethod]
    public async Task Async_provider_client_accepts_only_a_valid_signed_checkpoint()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var unsigned = new EvidenceRevocationCheckpointV1(
            1, "provider.test", "repo:owner/name", 3, new string('a', 64),
            "checkpoint-3", now.AddSeconds(-2).ToUnixTimeMilliseconds(),
            now.AddMinutes(2).ToUnixTimeMilliseconds(), "provider-key", string.Empty);
        var checkpoint = unsigned with
        {
            Signature = Convert.ToBase64String(SignLowS(
                signer, EvidenceRevocationProviderProtocolV1.CreateCheckpointSignaturePayload(unsigned)))
        };
        var json = JsonSerializer.Serialize(checkpoint, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });
        using var handler = new DelegateHttpMessageHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            }));
        using var http = new HttpClient(handler);
        var trust = new EvidenceRevocationProviderTrustV1(
            "provider.test",
            new Dictionary<string, byte[]> { ["provider-key"] = signer.ExportSubjectPublicKeyInfo() });
        var client = new EvidenceRevocationProviderAsyncClientV1(
            http, new Uri("https://provider.example/"), trust,
            TimeSpan.FromSeconds(2));

        var actual = await client.ReadCheckpointAsync(
            "repo:owner/name", now, TimeSpan.FromSeconds(5), TimeSpan.FromMinutes(5));

        Assert.AreEqual(checkpoint.Sequence, actual.Sequence);
        Assert.AreEqual(checkpoint.HistoryHash, actual.HistoryHash);
    }

    [TestMethod]
    public async Task Async_provider_client_reports_post_timeout_as_unknown_outcome()
    {
        using var handler = new DelegateHttpMessageHandler(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK);
        });
        using var http = new HttpClient(handler);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var trust = new EvidenceRevocationProviderTrustV1(
            "provider.test",
            new Dictionary<string, byte[]> { ["provider-key"] = signer.ExportSubjectPublicKeyInfo() });
        var client = new EvidenceRevocationProviderAsyncClientV1(
            http, new Uri("https://provider.example/"), trust,
            TimeSpan.FromMilliseconds(50));
        var request = new EvidenceRevocationRequestV1(
            "provider.test", "repo:owner/name",
            "00112233445566778899aabbccddeeff", "key-2026-a", "compromise",
            0, new string('0', 64), "ffeeddccbbaa99887766554433221100",
            Array.Empty<string>());

        var exception = await Assert.ThrowsExceptionAsync<EvidenceRevocationOutcomeUnknownException>(
            () => client.SubmitRevocationAsync(request));

        Assert.AreEqual(request.OperationId, exception.OperationId);
    }

    private sealed class DelegateHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }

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
    public void Verifies_expected_provenance_through_verifier_controlled_key_registry()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var registry = CreateRegistry("test-key", key);

        Assert.IsTrue(manifest.VerifyForExpectedProvenance(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40)));

        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, registry, "attacker/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40)));
        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, registry, "owner/repo", new string('c', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40)));
        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/untrusted.yml", new string('b', 40)));
        Assert.IsFalse(manifest.VerifyForExpectedProvenance(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('d', 40)));
    }

    [TestMethod]
    public void Requires_exact_independent_github_run_job_and_artifact_identity()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var registry = CreateRegistry("test-key", key);

        Assert.IsTrue(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40),
            9001, 1, "build-and-test / windows-latest", "evidence.zip"));

        Assert.IsFalse(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40),
            9002, 1, "build-and-test / windows-latest", "evidence.zip"));
        Assert.IsFalse(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40),
            9001, 2, "build-and-test / windows-latest", "evidence.zip"));
        Assert.IsFalse(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40),
            9001, 1, "untrusted-job", "evidence.zip"));
        Assert.IsFalse(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40),
            9001, 1, "build-and-test / windows-latest", "replacement.zip"));
        Assert.IsFalse(manifest.VerifyForExpectedRun(
            Artifact, registry, "owner/repo", new string('a', 40),
            ".github/workflows/audit-ci.yml", new string('b', 40),
            0, 1, "build-and-test / windows-latest", "evidence.zip"));
    }

    [TestMethod]
    public void Binds_manifest_to_independent_github_run_job_and_artifact_api_metadata()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var registry = CreateRegistry("test-key", key);
        var archive = CreateArtifactArchive(Artifact);
        var runJson = JsonSerializer.Serialize(new
        {
            id = 9001L,
            run_attempt = 1,
            workflow_id = 451889513L,
            path = ".github/workflows/audit-ci.yml",
            @event = "pull_request",
            status = "completed",
            conclusion = "success",
            head_sha = new string('a', 40),
            repository = new { id = 12345L, full_name = "owner/repo" },
            head_repository = new { id = 12345L }
        });
        var jobJson = JsonSerializer.Serialize(new
        {
            run_id = 9001L,
            run_attempt = 1,
            name = "build-and-test / windows-latest",
            status = "completed",
            conclusion = "success",
            labels = new[] { "windows-2025" }
        });
        var artifactJson = JsonSerializer.Serialize(new
        {
            id = 777L,
            name = "evidence.zip",
            expired = false,
            digest = "sha256:" + Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant(),
            workflow_run = new
            {
                id = 9001L,
                repository_id = 12345L,
                head_repository_id = 12345L,
                head_sha = new string('a', 40)
            }
        });

        Assert.IsTrue(GitHubActionsEvidenceVerifier.Verify(
            Artifact, archive, "evidence.json", runJson, jobJson, artifactJson, manifest, registry,
            "owner/repo", 12345, 451889513, ".github/workflows/audit-ci.yml",
            new string('b', 40), "pull_request"));

        Assert.IsFalse(GitHubActionsEvidenceVerifier.Verify(
            Artifact, archive, "evidence.json", runJson.Replace("9001", "9002", StringComparison.Ordinal),
            jobJson, artifactJson, manifest, registry, "owner/repo", 12345, 451889513,
            ".github/workflows/audit-ci.yml", new string('b', 40), "pull_request"));

        Assert.IsFalse(GitHubActionsEvidenceVerifier.Verify(
            Artifact, archive, "evidence.json", runJson, jobJson,
            artifactJson.Replace("\"expired\":false", "\"expired\":true", StringComparison.Ordinal),
            manifest, registry, "owner/repo", 12345, 451889513,
            ".github/workflows/audit-ci.yml", new string('b', 40), "pull_request"));

        Assert.IsFalse(GitHubActionsEvidenceVerifier.Verify(
            Artifact, archive, "evidence.json", runJson.Replace("owner/repo", "attacker/repo", StringComparison.Ordinal),
            jobJson, artifactJson, manifest, registry, "owner/repo", 12345, 451889513,
            ".github/workflows/audit-ci.yml", new string('b', 40), "pull_request"));

        Assert.IsFalse(GitHubActionsEvidenceVerifier.Verify(
            Artifact, archive, "evidence.json", runJson,
            jobJson.Replace("windows-2025", "ubuntu-latest", StringComparison.Ordinal),
            artifactJson, manifest, registry, "owner/repo", 12345, 451889513,
            ".github/workflows/audit-ci.yml", new string('b', 40), "pull_request"));

        Assert.IsFalse(GitHubActionsEvidenceVerifier.Verify(
            Artifact, archive, "evidence.json", runJson, jobJson,
            artifactJson.Replace("\"head_repository_id\":12345", "\"head_repository_id\":54321", StringComparison.Ordinal),
            manifest, registry, "owner/repo", 12345, 451889513,
            ".github/workflows/audit-ci.yml", new string('b', 40), "pull_request"));

        var archiveWithDifferentEvidence = CreateArtifactArchive(Encoding.UTF8.GetBytes("different evidence"));
        var metadataForDifferentArchive = artifactJson.Replace(
            Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant(),
            Convert.ToHexString(SHA256.HashData(archiveWithDifferentEvidence)).ToLowerInvariant(),
            StringComparison.Ordinal);
        Assert.IsFalse(GitHubActionsEvidenceVerifier.Verify(
            Artifact, archiveWithDifferentEvidence, "evidence.json",
            runJson, jobJson, metadataForDifferentArchive, manifest, registry,
            "owner/repo", 12345, 451889513, ".github/workflows/audit-ci.yml",
            new string('b', 40), "pull_request"));

        Assert.IsFalse(GitHubActionsEvidenceVerifier.Verify(
            Artifact, Encoding.UTF8.GetBytes("tampered archive"), "evidence.json",
            runJson, jobJson, artifactJson, manifest, registry,
            "owner/repo", 12345, 451889513, ".github/workflows/audit-ci.yml",
            new string('b', 40), "pull_request"));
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
    public void Rejects_a_valid_signature_when_its_trusted_key_is_revoked()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest(key);
        var spki = key.ExportSubjectPublicKeyInfo();
        var revokedRegistry = new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey(
                    "test-key",
                    Convert.ToBase64String(spki),
                    Convert.ToHexString(SHA256.HashData(spki)),
                    Revoked: true,
                    RevokedAtUtc: DateTimeOffset.Parse("2026-12-13T11:00:00Z"))
            });

        // Even a signature whose claimed collection time predates revocation is denied:
        // this implementation has no independently trusted timestamp to establish that fact.
        Assert.IsFalse(manifest.Verify(Artifact, revokedRegistry));
        Assert.IsTrue(revokedRegistry.IsRevoked("test-key"));
        Assert.IsNull(revokedRegistry.ResolvePublicKey("test-key"));
    }

    [TestMethod]
    public void Requires_consistent_key_revocation_metadata()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        var fingerprint = Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(spki)));

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey("missing-revocation-time", spki, fingerprint, Revoked: true)
            }));

        Assert.ThrowsException<ArgumentException>(() => new TrustedEvidenceKeyRegistry(
            new[]
            {
                new TrustedEvidencePublicKey(
                    "active-with-revocation-time",
                    spki,
                    fingerprint,
                    Revoked: false,
                    RevokedAtUtc: DateTimeOffset.Parse("2026-12-13T11:00:00Z"))
            }));
    }

    [TestMethod]
    public void Local_journal_inspection_helpers_are_not_public_api()
    {
        Assert.IsFalse(typeof(EvidenceRevocationAnchorValidation).IsPublic);

        var publicMethods = typeof(PersistentEvidenceKeyRevocationStore)
            .GetMethods(BindingFlags.Instance | BindingFlags.Public)
            .Select(method => method.Name)
            .ToHashSet(StringComparer.Ordinal);

        Assert.IsFalse(publicMethods.Contains(nameof(PersistentEvidenceKeyRevocationStore.IsRevoked)));
        Assert.IsFalse(publicMethods.Contains(nameof(PersistentEvidenceKeyRevocationStore.GetAnchorState)));
        Assert.IsFalse(publicMethods.Contains(nameof(PersistentEvidenceKeyRevocationStore.GetHighWaterSequence)));
    }

    [TestMethod]
    public void External_anchor_read_contract_does_not_expose_sequence_hash_only_mutation()
    {
        var methods = typeof(IEvidenceRevocationHighWaterAnchor)
            .GetMethods(BindingFlags.Instance | BindingFlags.Public);

        CollectionAssert.AreEqual(new[] { nameof(IEvidenceRevocationHighWaterAnchor.ReadState) },
            methods.Select(method => method.Name).ToArray());
    }

    [TestMethod]
    public void Local_only_revocation_append_is_not_exposed_as_public_api()
    {
        var publicMethod = typeof(PersistentEvidenceKeyRevocationStore).GetMethod(
            nameof(PersistentEvidenceKeyRevocationStore.Revoke),
            BindingFlags.Instance | BindingFlags.Public);
        var internalMethod = typeof(PersistentEvidenceKeyRevocationStore).GetMethod(
            nameof(PersistentEvidenceKeyRevocationStore.Revoke),
            BindingFlags.Instance | BindingFlags.NonPublic);

        Assert.IsNull(publicMethod);
        Assert.IsNotNull(internalMethod);
    }

    [TestMethod]
    public void Persistent_revocation_survives_store_recreation_and_is_idempotent()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            var first = new PersistentEvidenceKeyRevocationStore(journal);
            Assert.AreEqual(0L, first.GetHighWaterSequence());
            Assert.AreEqual(1L, first.Revoke("key-a", DateTimeOffset.Parse("2026-12-13T11:00:00Z")));
            Assert.IsTrue(first.IsRevoked("key-a"));

            var restarted = new PersistentEvidenceKeyRevocationStore(journal);
            Assert.IsTrue(restarted.IsRevoked("key-a"));
            Assert.AreEqual(1L, restarted.GetHighWaterSequence());
            Assert.AreEqual(1L, restarted.Revoke("key-a", DateTimeOffset.Parse("2026-12-13T12:00:00Z")));
            Assert.AreEqual(1L, restarted.GetHighWaterSequence());
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public async Task Multiple_store_instances_serialize_concurrent_revocations_without_lost_updates()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            var stores = Enumerable.Range(0, 8)
                .Select(_ => new PersistentEvidenceKeyRevocationStore(journal))
                .ToArray();
            var tasks = stores.Select((store, index) => Task.Run(() =>
                store.Revoke("key-" + index, DateTimeOffset.Parse("2026-12-13T11:00:00Z"))));
            var sequences = await Task.WhenAll(tasks);

            Assert.AreEqual(8, sequences.Distinct().Count());
            var recovered = new PersistentEvidenceKeyRevocationStore(journal);
            Assert.AreEqual(8L, recovered.GetHighWaterSequence());
            for (var index = 0; index < 8; index++)
            {
                Assert.IsTrue(recovered.IsRevoked("key-" + index));
            }
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Persistent_revocation_journal_fails_closed_on_truncated_or_modified_history()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            var store = new PersistentEvidenceKeyRevocationStore(journal);
            store.Revoke("key-a", DateTimeOffset.Parse("2026-12-13T11:00:00Z"));
            File.AppendAllText(journal, "{incomplete", new UTF8Encoding(false));

            var recovered = new PersistentEvidenceKeyRevocationStore(journal);
            Assert.ThrowsException<InvalidDataException>(() => recovered.IsRevoked("key-a"));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Persistent_revocation_rejects_default_timestamp()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new PersistentEvidenceKeyRevocationStore(Path.Combine(directory, "revocations.jsonl"));
            Assert.ThrowsException<ArgumentOutOfRangeException>(() => store.Revoke("key-a", default));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Persistent_revocation_journal_fails_closed_on_null_hash_field()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            Directory.CreateDirectory(directory);
            var record = "{\"schemaVersion\":1,\"sequence\":1,\"keyId\":\"key-a\",\"revokedAtUtc\":\"2026-12-13T11:00:00+00:00\",\"previousHash\":\"" + new string('0', 64) + "\",\"recordHash\":null}\n";
            File.WriteAllText(journal, record, new UTF8Encoding(false));

            var store = new PersistentEvidenceKeyRevocationStore(journal);
            Assert.ThrowsException<InvalidDataException>(() => store.IsRevoked("key-a"));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Independent_high_water_anchor_rejects_a_rolled_back_local_journal()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            var store = new PersistentEvidenceKeyRevocationStore(journal);
            store.Revoke("key-a", DateTimeOffset.Parse("2026-12-13T11:00:00Z"));
            var anchor = new TestHighWaterAnchor(2, new string('0', 64));

            Assert.IsFalse(EvidenceRevocationAnchorValidation.ValidateSynchronizedState(store, anchor));
            Assert.AreEqual(2L, anchor.ReadState().Sequence);
            Assert.AreEqual(1L, store.GetHighWaterSequence());
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Independent_high_water_anchor_rejects_unanchored_local_suffix_without_promoting_it()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            var store = new PersistentEvidenceKeyRevocationStore(journal);
            store.Revoke("key-a", DateTimeOffset.Parse("2026-12-13T11:00:00Z"));
            var anchored = store.GetAnchorState();
            var anchor = new TestHighWaterAnchor(anchored.Sequence, anchored.JournalHash);

            // This is a structurally valid local append, but it has no independent
            // provider authorization and therefore must not promote the checkpoint.
            store.Revoke("key-b", DateTimeOffset.Parse("2026-12-13T11:01:00Z"));
            var local = store.GetAnchorState();

            Assert.IsFalse(EvidenceRevocationAnchorValidation.ValidateSynchronizedState(store, anchor));
            Assert.AreEqual(anchored.Sequence, anchor.ReadState().Sequence);
            Assert.AreEqual(anchored.JournalHash, anchor.ReadState().JournalHash);
            Assert.AreEqual(anchored.Sequence + 1, local.Sequence);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Independent_high_water_anchor_rejects_same_sequence_with_different_journal_hash()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            var store = new PersistentEvidenceKeyRevocationStore(journal);
            store.Revoke("key-a", DateTimeOffset.Parse("2026-12-13T11:00:00Z"));
            var anchor = new TestHighWaterAnchor(1, new string('A', 64));

            Assert.IsFalse(EvidenceRevocationAnchorValidation.ValidateSynchronizedState(store, anchor));
            Assert.AreEqual(1L, anchor.ReadState().Sequence);
            Assert.AreEqual(new string('A', 64), anchor.ReadState().JournalHash);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Persistent_key_resolver_fails_closed_when_local_journal_is_not_anchored()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var registry = CreateRegistry("test-key", key);
            var store = new PersistentEvidenceKeyRevocationStore(journal);
            store.Revoke("revoked-key", DateTimeOffset.Parse("2026-12-13T11:00:00Z"));
            var anchored = store.GetAnchorState();
            var anchor = new TestHighWaterAnchor(anchored.Sequence, anchored.JournalHash);
            var resolver = new PersistentRevocationAwareEvidenceKeyResolver(registry, store, anchor);

            Assert.IsFalse(resolver.IsRevoked("test-key"));
            using (var resolved = resolver.ResolvePublicKey("test-key"))
            {
                Assert.IsNotNull(resolved);
            }

            // A valid local-only suffix must block the actual key-resolution path,
            // not merely fail an independently invoked validation helper.
            store.Revoke("unapproved-key", DateTimeOffset.Parse("2026-12-13T11:01:00Z"));
            Assert.ThrowsException<InvalidOperationException>(() => resolver.IsRevoked("test-key"));
            Assert.ThrowsException<InvalidOperationException>(() => resolver.ResolvePublicKey("test-key"));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Persistent_key_resolver_rejects_malformed_external_checkpoint()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wintun-audit-" + Guid.NewGuid().ToString("N"));
        var journal = Path.Combine(directory, "revocations.jsonl");
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var registry = CreateRegistry("test-key", key);
            var store = new PersistentEvidenceKeyRevocationStore(journal);
            var anchor = new TestHighWaterAnchor(0, "not-a-sha256-hash");
            var resolver = new PersistentRevocationAwareEvidenceKeyResolver(registry, store, anchor);

            Assert.ThrowsException<InvalidOperationException>(() => resolver.IsRevoked("test-key"));
            Assert.ThrowsException<InvalidOperationException>(() => resolver.ResolvePublicKey("test-key"));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    private static byte[] CreateArtifactArchive(byte[] evidence)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("evidence.json", CompressionLevel.Optimal);
            using var entryStream = entry.Open();
            entryStream.Write(evidence);
        }

        return stream.ToArray();
    }

    private sealed class TestHighWaterAnchor(long initialSequence, string initialHash) : IEvidenceRevocationHighWaterAnchor
    {
        private readonly object _gate = new();
        private EvidenceRevocationAnchorState _state = new(initialSequence, initialHash);

        public EvidenceRevocationAnchorState ReadState()
        {
            lock (_gate)
            {
                return _state;
            }
        }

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
