using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Native;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class NativeNetworkDataCollectorTests
{
    [TestMethod]
    public void Ipv4_sockaddr_bytes_are_projected_in_network_order()
    {
        var address = new NativeSockaddrInet
        {
            Family = IpHelperNativeMethods.AddressFamilyIpv4,
            AddressOrFlowInfo = 0x0101A8C0
        };

        Assert.AreEqual("192.168.1.1", NativeNetworkDataCollector.ToIpAddress(address).ToString());
    }

    [TestMethod]
    public void Ipv6_sockaddr_bytes_and_scope_are_projected()
    {
        var address = new NativeSockaddrInet
        {
            Family = IpHelperNativeMethods.AddressFamilyIpv6,
            AddressPart0 = 0xB80D0120,
            AddressPart1 = 0,
            AddressPart2 = 0,
            AddressPart3 = 0x01000000,
            ScopeId = 0
        };

        Assert.AreEqual("2001:db8::1", NativeNetworkDataCollector.ToIpAddress(address).ToString());
    }

    [TestMethod]
    public void Route_prefix_length_validation_uses_family_specific_bounds()
    {
        NativeNetworkDataCollector.ValidatePrefixLength(
            IpHelperNativeMethods.AddressFamilyIpv4,
            0);
        NativeNetworkDataCollector.ValidatePrefixLength(
            IpHelperNativeMethods.AddressFamilyIpv4,
            32);
        NativeNetworkDataCollector.ValidatePrefixLength(
            IpHelperNativeMethods.AddressFamilyIpv6,
            0);
        NativeNetworkDataCollector.ValidatePrefixLength(
            IpHelperNativeMethods.AddressFamilyIpv6,
            128);

        Assert.ThrowsException<InvalidDataException>(
            () => NativeNetworkDataCollector.ValidatePrefixLength(
                IpHelperNativeMethods.AddressFamilyIpv4,
                33));
        Assert.ThrowsException<InvalidDataException>(
            () => NativeNetworkDataCollector.ValidatePrefixLength(
                IpHelperNativeMethods.AddressFamilyIpv6,
                129));
        Assert.ThrowsException<InvalidDataException>(
            () => NativeNetworkDataCollector.ValidatePrefixLength(999, 0));
    }

    [TestMethod]
    public void Ipv6_link_local_scope_id_round_trips_through_sockaddr_inet()
    {
        var address = System.Net.IPAddress.Parse("fe80::1%42");

        var native = NativeNetworkDataCollector.ToSockaddrInet(address);
        var projected = NativeNetworkDataCollector.ToIpAddress(native);

        Assert.AreEqual(IpHelperNativeMethods.AddressFamilyIpv6, native.Family);
        Assert.AreEqual((uint)42, native.ScopeId);
        Assert.AreEqual(42L, projected.ScopeId);
        CollectionAssert.AreEqual(address.GetAddressBytes(), projected.GetAddressBytes());
    }

    [TestMethod]
    public void Ipv6_scope_id_round_trips_at_native_uint_maximum_and_rejects_overflow()
    {
        var addressBytes = System.Net.IPAddress.Parse("fe80::1").GetAddressBytes();
        var maximumScope = new System.Net.IPAddress(addressBytes, uint.MaxValue);

        var native = NativeNetworkDataCollector.ToSockaddrInet(maximumScope);
        var projected = NativeNetworkDataCollector.ToIpAddress(native);

        Assert.AreEqual(uint.MaxValue, native.ScopeId);
        Assert.AreEqual((long)uint.MaxValue, projected.ScopeId);
        Assert.ThrowsException<ArgumentOutOfRangeException>(
            () => new System.Net.IPAddress(addressBytes, (long)uint.MaxValue + 1));
    }

    [TestMethod]
    public void Unsupported_sockaddr_family_is_not_silently_converted()
    {
        var address = new NativeSockaddrInet { Family = 0 };

        Assert.ThrowsException<InvalidDataException>(
            () => NativeNetworkDataCollector.ToIpAddress(address));
    }

    [TestMethod]
    public void Combined_metric_is_route_offset_plus_interface_metric()
    {
        Assert.AreEqual((ulong)20, NativeNetworkDataCollector.ComputeCombinedMetric(12, 8));
    }

    [TestMethod]
    public void Combined_metric_is_unknown_when_route_offset_is_unused_or_interface_metric_missing()
    {
        Assert.IsNull(NativeNetworkDataCollector.ComputeCombinedMetric(uint.MaxValue, 8));
        Assert.IsNull(NativeNetworkDataCollector.ComputeCombinedMetric(12, null));
    }
    [TestMethod]
    public void Ipv4_destination_is_projected_to_sockaddr_inet()
    {
        var address = System.Net.IPAddress.Parse("192.168.1.1");
        var native = NativeNetworkDataCollector.ToSockaddrInet(address);

        Assert.AreEqual(IpHelperNativeMethods.AddressFamilyIpv4, native.Family);
        Assert.AreEqual(0x0101A8C0u, native.AddressOrFlowInfo);
    }

    [TestMethod]
    public void Ipv6_destination_is_projected_to_sockaddr_inet()
    {
        var address = System.Net.IPAddress.Parse("2001:db8::1");
        var native = NativeNetworkDataCollector.ToSockaddrInet(address);

        Assert.AreEqual(IpHelperNativeMethods.AddressFamilyIpv6, native.Family);
        Assert.AreEqual(0xB80D0120u, native.AddressPart0);
        Assert.AreEqual(0u, native.AddressPart1);
        Assert.AreEqual(0u, native.AddressPart2);
        Assert.AreEqual(0x01000000u, native.AddressPart3);
    }

}
