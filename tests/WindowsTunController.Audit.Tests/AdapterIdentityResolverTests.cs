using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Models;
using WindowsTunController.Audit.Native;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class AdapterIdentityResolverTests
{
    [TestMethod]
    public void Guid_luid_and_ipv4_ipv6_indices_are_consistent()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv4", 123, 7, 10, false, 1500),
            new IpInterfaceMetricSnapshot("ipv6", 123, 19, 20, false, 1500)
        };

        var result = AdapterIdentityResolver.ValidateMapped(123, 7, 7, 19, metrics);

        Assert.AreEqual("collected", result.Status);
        Assert.AreEqual((ulong)123, result.InterfaceLuid);
        Assert.AreEqual((uint)7, result.NativeInterfaceIndex);
        Assert.AreEqual(0, result.Errors.Count);
    }

    [TestMethod]
    public void IPv4_and_ipv6_managed_indices_are_checked_against_their_own_family_rows()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv4", 123, 7, 10, false, 1500),
            new IpInterfaceMetricSnapshot("ipv6", 123, 19, 20, false, 1500)
        };

        var result = AdapterIdentityResolver.ValidateMapped(123, 7, 8, 20, metrics);

        Assert.AreEqual("inconsistent", result.Status);
        Assert.IsTrue(result.Errors.Any(error => error.Contains("ipv4", StringComparison.Ordinal)));
        Assert.IsTrue(result.Errors.Any(error => error.Contains("ipv6", StringComparison.Ordinal)));
    }

    [TestMethod]
    public void Native_interface_rows_must_match_the_guid_resolved_luid()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv4", 999, 7, 10, false, 1500),
            new IpInterfaceMetricSnapshot("ipv6", 999, 19, 20, false, 1500)
        };

        var result = AdapterIdentityResolver.ValidateMapped(123, 7, 7, 19, metrics);

        Assert.AreEqual("partial", result.Status);
        Assert.IsTrue(result.Errors.Count > 0);
    }

    [TestMethod]
    public void Missing_family_row_is_partial_not_a_false_success()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv4", 123, 7, 10, false, 1500)
        };

        var result = AdapterIdentityResolver.ValidateMapped(123, 7, 7, 19, metrics);

        Assert.AreEqual("partial", result.Status);
        Assert.IsTrue(result.Errors.Any(error => error.Contains("ipv6", StringComparison.Ordinal)));
    }

    [TestMethod]
    public void Duplicate_family_rows_are_reported_as_inconsistent()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv4", 123, 7, 10, false, 1500),
            new IpInterfaceMetricSnapshot("ipv4", 123, 7, 11, false, 1500),
            new IpInterfaceMetricSnapshot("ipv6", 123, 19, 20, false, 1500)
        };

        var result = AdapterIdentityResolver.ValidateMapped(123, 7, 7, 19, metrics);

        Assert.AreEqual("inconsistent", result.Status);
    }

    [TestMethod]
    public void Invalid_adapter_guid_is_reported_without_native_calls()
    {
        var result = AdapterIdentityResolver.Resolve("not-a-guid", 7, 19, []);

        Assert.AreEqual("invalid-guid", result.Status);
        Assert.IsNull(result.InterfaceLuid);
        Assert.IsNull(result.NativeInterfaceIndex);
        Assert.AreEqual(1, result.Errors.Count);
    }
}
