using System.Runtime.InteropServices;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Native;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class NativeAbiLayoutTests
{
    [TestMethod]
    public void Route_structures_match_x64_windows_sdk_abi_probe()
    {
        EnsureX64();

        Assert.AreEqual(8, Marshal.SizeOf<NativeNetLuid>());
        AssertOffset<NativeNetLuid>(nameof(NativeNetLuid.Value), 0);

        Assert.AreEqual(28, Marshal.SizeOf<NativeSockaddrInet>());
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.Family), 0);
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.Port), 2);
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.AddressOrFlowInfo), 4);
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.AddressPart0), 8);
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.AddressPart1), 12);
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.AddressPart2), 16);
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.AddressPart3), 20);
        AssertOffset<NativeSockaddrInet>(nameof(NativeSockaddrInet.ScopeId), 24);

        Assert.AreEqual(32, Marshal.SizeOf<NativeIpAddressPrefix>());
        AssertOffset<NativeIpAddressPrefix>(nameof(NativeIpAddressPrefix.Prefix), 0);
        AssertOffset<NativeIpAddressPrefix>(nameof(NativeIpAddressPrefix.PrefixLength), 28);

        Assert.AreEqual(104, Marshal.SizeOf<NativeMibIpForwardRow2>());
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.InterfaceLuid), 0);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.InterfaceIndex), 8);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.DestinationPrefix), 12);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.NextHop), 44);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.SitePrefixLength), 72);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.ValidLifetime), 76);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.PreferredLifetime), 80);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.Metric), 84);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.Protocol), 88);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.Loopback), 92);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.AutoconfigureAddress), 93);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.Publish), 94);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.Immortal), 95);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.Age), 96);
        AssertOffset<NativeMibIpForwardRow2>(nameof(NativeMibIpForwardRow2.Origin), 100);
    }

    [TestMethod]
    public void Interface_row_matches_x64_windows_sdk_abi_probe()
    {
        EnsureX64();

        Assert.AreEqual(168, Marshal.SizeOf<NativeMibIpInterfaceRow>());
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.Family), 0);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.InterfaceLuid), 8);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.InterfaceIndex), 16);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.MaxReassemblySize), 20);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.InterfaceIdentifier), 24);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.MinRouterAdvertisementInterval), 32);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.MaxRouterAdvertisementInterval), 36);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.AdvertisingEnabled), 40);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.ForwardingEnabled), 41);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.WeakHostSend), 42);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.WeakHostReceive), 43);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.UseAutomaticMetric), 44);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.UseNeighborUnreachabilityDetection), 45);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.ManagedAddressConfigurationSupported), 46);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.OtherStatefulConfigurationSupported), 47);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.AdvertiseDefaultRoute), 48);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.RouterDiscoveryBehavior), 52);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.DadTransmits), 56);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.BaseReachableTime), 60);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.RetransmitTime), 64);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.PathMtuDiscoveryTimeout), 68);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.LinkLocalAddressBehavior), 72);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.LinkLocalAddressTimeout), 76);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.ZoneIndices), 80);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.SitePrefixLength), 144);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.Metric), 148);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.NlMtu), 152);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.Connected), 156);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.SupportsWakeUpPatterns), 157);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.SupportsNeighborDiscovery), 158);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.SupportsRouterDiscovery), 159);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.ReachableTime), 160);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.TransmitOffload), 164);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.ReceiveOffload), 165);
        AssertOffset<NativeMibIpInterfaceRow>(nameof(NativeMibIpInterfaceRow.DisableDefaultRoutes), 166);
    }

    [TestMethod]
    public void Flexible_table_headers_match_x64_windows_sdk_layout()
    {
        EnsureX64();

        Assert.AreEqual(112, Marshal.SizeOf<NativeMibIpForwardTable2Header>());
        AssertOffset<NativeMibIpForwardTable2Header>(nameof(NativeMibIpForwardTable2Header.NumEntries), 0);
        AssertOffset<NativeMibIpForwardTable2Header>(nameof(NativeMibIpForwardTable2Header.FirstEntry), 8);

        Assert.AreEqual(176, Marshal.SizeOf<NativeMibIpInterfaceTableHeader>());
        AssertOffset<NativeMibIpInterfaceTableHeader>(nameof(NativeMibIpInterfaceTableHeader.NumEntries), 0);
        AssertOffset<NativeMibIpInterfaceTableHeader>(nameof(NativeMibIpInterfaceTableHeader.FirstEntry), 8);
    }

    private static void EnsureX64()
    {
        if (IntPtr.Size != 8)
        {
            Assert.Inconclusive("These expected offsets were measured with the x64 Windows SDK.");
        }
    }

    private static void AssertOffset<T>(string fieldName, int expected) =>
        Assert.AreEqual(expected, Marshal.OffsetOf<T>(fieldName).ToInt32(), $"{typeof(T).Name}.{fieldName}");
}
