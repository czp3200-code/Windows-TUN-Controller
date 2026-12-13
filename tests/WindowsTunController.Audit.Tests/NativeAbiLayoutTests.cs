using System.Runtime.InteropServices;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class NativeAbiLayoutTests
{
    [TestMethod]
    public void Route_structures_match_x64_windows_sdk_abi_probe()
    {
        EnsureX64();

        Assert.AreEqual(8, Marshal.SizeOf<NetLuid>());
        Assert.AreEqual(28, Marshal.SizeOf<SockaddrInet>());
        Assert.AreEqual(32, Marshal.SizeOf<IpAddressPrefix>());
        AssertOffset<IpAddressPrefix>(nameof(IpAddressPrefix.Prefix), 0);
        AssertOffset<IpAddressPrefix>(nameof(IpAddressPrefix.PrefixLength), 28);

        Assert.AreEqual(104, Marshal.SizeOf<MibIpForwardRow2>());
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.InterfaceLuid), 0);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.InterfaceIndex), 8);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.DestinationPrefix), 12);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.NextHop), 44);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.SitePrefixLength), 72);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.ValidLifetime), 76);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.PreferredLifetime), 80);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.Metric), 84);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.Protocol), 88);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.Loopback), 92);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.AutoconfigureAddress), 93);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.Publish), 94);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.Immortal), 95);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.Age), 96);
        AssertOffset<MibIpForwardRow2>(nameof(MibIpForwardRow2.Origin), 100);
    }

    [TestMethod]
    public void Interface_row_matches_x64_windows_sdk_abi_probe()
    {
        EnsureX64();

        Assert.AreEqual(168, Marshal.SizeOf<MibIpInterfaceRow>());
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.Family), 0);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.InterfaceLuid), 8);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.InterfaceIndex), 16);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.MaxReassemblySize), 20);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.InterfaceIdentifier), 24);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.MinRouterAdvertisementInterval), 32);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.MaxRouterAdvertisementInterval), 36);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.AdvertisingEnabled), 40);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.ForwardingEnabled), 41);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.WeakHostSend), 42);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.WeakHostReceive), 43);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.UseAutomaticMetric), 44);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.UseNeighborUnreachabilityDetection), 45);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.ManagedAddressConfigurationSupported), 46);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.OtherStatefulConfigurationSupported), 47);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.AdvertiseDefaultRoute), 48);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.RouterDiscoveryBehavior), 52);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.DadTransmits), 56);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.BaseReachableTime), 60);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.RetransmitTime), 64);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.PathMtuDiscoveryTimeout), 68);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.LinkLocalAddressBehavior), 72);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.LinkLocalAddressTimeout), 76);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.ZoneIndices), 80);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.SitePrefixLength), 144);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.Metric), 148);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.NlMtu), 152);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.Connected), 156);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.SupportsWakeUpPatterns), 157);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.SupportsNeighborDiscovery), 158);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.SupportsRouterDiscovery), 159);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.ReachableTime), 160);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.TransmitOffload), 164);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.ReceiveOffload), 165);
        AssertOffset<MibIpInterfaceRow>(nameof(MibIpInterfaceRow.DisableDefaultRoutes), 166);
    }

    [TestMethod]
    public void Flexible_table_headers_match_x64_windows_sdk_layout()
    {
        EnsureX64();

        Assert.AreEqual(112, Marshal.SizeOf<MibIpForwardTable2Header>());
        AssertOffset<MibIpForwardTable2Header>(nameof(MibIpForwardTable2Header.NumEntries), 0);
        AssertOffset<MibIpForwardTable2Header>(nameof(MibIpForwardTable2Header.FirstEntry), 8);

        Assert.AreEqual(176, Marshal.SizeOf<MibIpInterfaceTableHeader>());
        AssertOffset<MibIpInterfaceTableHeader>(nameof(MibIpInterfaceTableHeader.NumEntries), 0);
        AssertOffset<MibIpInterfaceTableHeader>(nameof(MibIpInterfaceTableHeader.FirstEntry), 8);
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

    [StructLayout(LayoutKind.Sequential)]
    private struct NetLuid
    {
        public ulong Value;
    }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    private struct SockaddrInet
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public uint AddressStorage;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IpAddressPrefix
    {
        public SockaddrInet Prefix;
        public byte PrefixLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpForwardRow2
    {
        public NetLuid InterfaceLuid;
        public uint InterfaceIndex;
        public IpAddressPrefix DestinationPrefix;
        public SockaddrInet NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime;
        public uint PreferredLifetime;
        public uint Metric;
        public int Protocol;
        public byte Loopback;
        public byte AutoconfigureAddress;
        public byte Publish;
        public byte Immortal;
        public uint Age;
        public int Origin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpForwardTable2Header
    {
        public uint NumEntries;
        public MibIpForwardRow2 FirstEntry;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpInterfaceRow
    {
        public ushort Family;
        public NetLuid InterfaceLuid;
        public uint InterfaceIndex;
        public uint MaxReassemblySize;
        public ulong InterfaceIdentifier;
        public uint MinRouterAdvertisementInterval;
        public uint MaxRouterAdvertisementInterval;
        public byte AdvertisingEnabled;
        public byte ForwardingEnabled;
        public byte WeakHostSend;
        public byte WeakHostReceive;
        public byte UseAutomaticMetric;
        public byte UseNeighborUnreachabilityDetection;
        public byte ManagedAddressConfigurationSupported;
        public byte OtherStatefulConfigurationSupported;
        public byte AdvertiseDefaultRoute;
        public int RouterDiscoveryBehavior;
        public uint DadTransmits;
        public uint BaseReachableTime;
        public uint RetransmitTime;
        public uint PathMtuDiscoveryTimeout;
        public int LinkLocalAddressBehavior;
        public uint LinkLocalAddressTimeout;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16, ArraySubType = UnmanagedType.U4)]
        public uint[] ZoneIndices;
        public uint SitePrefixLength;
        public uint Metric;
        public uint NlMtu;
        public byte Connected;
        public byte SupportsWakeUpPatterns;
        public byte SupportsNeighborDiscovery;
        public byte SupportsRouterDiscovery;
        public uint ReachableTime;
        public byte TransmitOffload;
        public byte ReceiveOffload;
        public byte DisableDefaultRoutes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpInterfaceTableHeader
    {
        public uint NumEntries;
        public MibIpInterfaceRow FirstEntry;
    }
}
