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
    public void Missing_ipv4_family_row_is_partial_not_a_false_success()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv6", 123, 19, 20, false, 1500)
        };

        var result = AdapterIdentityResolver.ValidateMapped(123, 7, 7, 19, metrics);

        Assert.AreEqual("partial", result.Status);
        Assert.IsTrue(result.Errors.Any(error => error.Contains("ipv4", StringComparison.Ordinal)));
    }

    [TestMethod]
    public void A_same_index_ipv6_row_with_a_different_luid_cannot_satisfy_ipv6_association()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv4", 123, 7, 10, false, 1500),
            new IpInterfaceMetricSnapshot("ipv6", 999, 19, 20, false, 1500)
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
    public void Duplicate_ipv6_family_rows_are_reported_as_inconsistent()
    {
        var metrics = new[]
        {
            new IpInterfaceMetricSnapshot("ipv4", 123, 7, 10, false, 1500),
            new IpInterfaceMetricSnapshot("ipv6", 123, 19, 20, false, 1500),
            new IpInterfaceMetricSnapshot("ipv6", 123, 19, 21, false, 1500)
        };

        var result = AdapterIdentityResolver.ValidateMapped(123, 7, 7, 19, metrics);

        Assert.AreEqual("inconsistent", result.Status);
        Assert.IsTrue(result.Errors.Any(error => error.Contains("ipv6", StringComparison.Ordinal)));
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

    [TestMethod]
    public void Guid_to_luid_native_error_code_is_preserved_as_failure_without_calling_next_api()
    {
        var indexCallCount = 0;
        AdapterIdentityResolver.GuidToLuidNativeCall guidToLuid =
            (ref Guid _, out NativeNetLuid luid) => { luid = default; return 1168; };
        AdapterIdentityResolver.LuidToIndexNativeCall luidToIndex =
            (ref NativeNetLuid _, out uint index) => { indexCallCount++; index = 0; return 0; };

        var result = AdapterIdentityResolver.Resolve(
            Guid.NewGuid().ToString(), 7, 19, [], guidToLuid, luidToIndex);

        Assert.AreEqual("guid-to-luid-failed", result.Status);
        Assert.IsNull(result.InterfaceLuid);
        Assert.IsNull(result.NativeInterfaceIndex);
        Assert.AreEqual(0, indexCallCount);
        Assert.AreEqual(1, result.Errors.Count);
    }

    [TestMethod]
    public void Guid_to_luid_native_exception_is_reported_as_failure()
    {
        AdapterIdentityResolver.GuidToLuidNativeCall guidToLuid =
            (ref Guid _, out NativeNetLuid luid) => throw new EntryPointNotFoundException("missing conversion entry point");
        AdapterIdentityResolver.LuidToIndexNativeCall luidToIndex =
            (ref NativeNetLuid _, out uint index) => { index = 0; return 0; };

        var result = AdapterIdentityResolver.Resolve(
            Guid.NewGuid().ToString(), 7, 19, [], guidToLuid, luidToIndex);

        Assert.AreEqual("guid-to-luid-failed", result.Status);
        Assert.IsNull(result.InterfaceLuid);
        Assert.IsTrue(result.Errors.Single().Contains("missing conversion entry point", StringComparison.Ordinal));
    }

    [TestMethod]
    public void Luid_to_index_native_error_code_preserves_luid_and_does_not_claim_success()
    {
        AdapterIdentityResolver.GuidToLuidNativeCall guidToLuid =
            (ref Guid _, out NativeNetLuid luid) => { luid = new NativeNetLuid { Value = 123 }; return 0; };
        AdapterIdentityResolver.LuidToIndexNativeCall luidToIndex =
            (ref NativeNetLuid _, out uint index) => { index = 0; return 1168; };

        var result = AdapterIdentityResolver.Resolve(
            Guid.NewGuid().ToString(), 7, 19, [], guidToLuid, luidToIndex);

        Assert.AreEqual("luid-to-index-failed", result.Status);
        Assert.AreEqual((ulong)123, result.InterfaceLuid);
        Assert.IsNull(result.NativeInterfaceIndex);
        Assert.AreEqual(1, result.Errors.Count);
    }

    [TestMethod]
    public void Luid_to_index_native_exception_is_reported_with_resolved_luid()
    {
        AdapterIdentityResolver.GuidToLuidNativeCall guidToLuid =
            (ref Guid _, out NativeNetLuid luid) => { luid = new NativeNetLuid { Value = 123 }; return 0; };
        AdapterIdentityResolver.LuidToIndexNativeCall luidToIndex =
            (ref NativeNetLuid _, out uint index) => throw new DllNotFoundException("iphlpapi unavailable");

        var result = AdapterIdentityResolver.Resolve(
            Guid.NewGuid().ToString(), 7, 19, [], guidToLuid, luidToIndex);

        Assert.AreEqual("luid-to-index-failed", result.Status);
        Assert.AreEqual((ulong)123, result.InterfaceLuid);
        Assert.IsNull(result.NativeInterfaceIndex);
        Assert.IsTrue(result.Errors.Single().Contains("iphlpapi unavailable", StringComparison.Ordinal));
    }
}
