using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.ProviderHost;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class ProviderClientIdentityMapTests
{
    private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

    [TestMethod]
    public void Create_MapsOnlyExplicitCertificateThumbprint()
    {
        var map = ProviderClientIdentityMap.Create(
        [
            new KeyValuePair<string, string?>(Thumbprint.ToLowerInvariant(), "workload:revoker")
        ]);

        Assert.IsTrue(map.TryResolvePrincipal(Thumbprint, out var principal));
        Assert.AreEqual("workload:revoker", principal);
        Assert.IsFalse(map.TryResolvePrincipal("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", out _));
    }

    [TestMethod]
    public void Create_RejectsMalformedThumbprint()
    {
        foreach (var malformed in new[]
        {
            "not-a-thumbprint",
            $"x{Thumbprint}",
            $"{Thumbprint}x",
            Thumbprint.Insert(20, ":"),
            Thumbprint.Insert(20, " ")
        })
        {
            Assert.ThrowsException<ArgumentException>(() =>
                ProviderClientIdentityMap.Create(
                [
                    new KeyValuePair<string, string?>(malformed, "workload:revoker")
                ]));
        }
    }

    [TestMethod]
    public void Create_RejectsDuplicateNormalizedThumbprints()
    {
        Assert.ThrowsException<InvalidOperationException>(() =>
            ProviderClientIdentityMap.Create(
            [
                new KeyValuePair<string, string?>(Thumbprint, "workload:first"),
                new KeyValuePair<string, string?>(Thumbprint.ToLowerInvariant(), "workload:second")
            ]));
    }

    [TestMethod]
    public void Create_RejectsEmptyMappingSet()
    {
        Assert.ThrowsException<InvalidOperationException>(() =>
            ProviderClientIdentityMap.Create(Array.Empty<KeyValuePair<string, string?>>()));
    }

    [TestMethod]
    public void Create_RejectsWhitespaceControlAndUnboundedPrincipals()
    {
        foreach (var invalidPrincipal in new[]
        {
            " workload:revoker",
            "workload:\trevoker",
            new string('a', 257)
        })
        {
            Assert.ThrowsException<ArgumentException>(() =>
                ProviderClientIdentityMap.Create(
                [
                    new KeyValuePair<string, string?>(Thumbprint, invalidPrincipal)
                ]));
        }
    }

    [TestMethod]
    public void TryResolvePrincipal_RejectsMalformedPresentedThumbprint()
    {
        var map = ProviderClientIdentityMap.Create(
        [
            new KeyValuePair<string, string?>(Thumbprint, "workload:revoker")
        ]);

        Assert.IsFalse(map.TryResolvePrincipal("malformed", out _));
        Assert.IsFalse(map.TryResolvePrincipal($"x{Thumbprint}", out _));
    }
}
