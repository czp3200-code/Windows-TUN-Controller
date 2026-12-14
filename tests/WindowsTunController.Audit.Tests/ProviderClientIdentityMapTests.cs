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
        Assert.ThrowsException<ArgumentException>(() =>
            ProviderClientIdentityMap.Create(
            [
                new KeyValuePair<string, string?>("not-a-thumbprint", "workload:revoker")
            ]));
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
    public void Create_RejectsUnboundedOrWhitespacePrincipal()
    {
        Assert.ThrowsException<ArgumentException>(() =>
            ProviderClientIdentityMap.Create(
            [
                new KeyValuePair<string, string?>(Thumbprint, " workload:revoker")
            ]));
    }

    [TestMethod]
    public void TryResolvePrincipal_RejectsMalformedPresentedThumbprint()
    {
        var map = ProviderClientIdentityMap.Create(
        [
            new KeyValuePair<string, string?>(Thumbprint, "workload:revoker")
        ]);

        Assert.IsFalse(map.TryResolvePrincipal("malformed", out _));
    }
}
