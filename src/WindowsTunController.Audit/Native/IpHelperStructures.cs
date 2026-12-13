using System.Runtime.InteropServices;

namespace WindowsTunController.Audit.Native;

[StructLayout(LayoutKind.Sequential, Pack = 8)]
internal struct NativeNetLuid
{
    public ulong Value;
}

[StructLayout(LayoutKind.Explicit, Pack = 4, Size = 28)]
internal struct NativeSockaddrInet
{
    [FieldOffset(0)] public ushort Family;
    [FieldOffset(2)] public ushort Port;
    [FieldOffset(4)] public uint AddressOrFlowInfo;
    [FieldOffset(8)] public uint AddressPart0;
    [FieldOffset(12)] public uint AddressPart1;
    [FieldOffset(16)] public uint AddressPart2;
    [FieldOffset(20)] public uint AddressPart3;
    [FieldOffset(24)] public uint ScopeId;
}

[StructLayout(LayoutKind.Sequential, Pack = 8)]
internal struct NativeIpAddressPrefix
{
    public NativeSockaddrInet Prefix;
    public byte PrefixLength;
}

[StructLayout(LayoutKind.Sequential, Pack = 8)]
internal struct NativeMibIpForwardRow2
{
    public NativeNetLuid InterfaceLuid;
    public uint InterfaceIndex;
    public NativeIpAddressPrefix DestinationPrefix;
    public NativeSockaddrInet NextHop;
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

[StructLayout(LayoutKind.Sequential, Pack = 8)]
internal struct NativeMibIpForwardTable2Header
{
    public uint NumEntries;
    public NativeMibIpForwardRow2 FirstEntry;
}

[StructLayout(LayoutKind.Sequential, Pack = 8)]
internal struct NativeMibIpInterfaceRow
{
    public ushort Family;
    public NativeNetLuid InterfaceLuid;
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

[StructLayout(LayoutKind.Sequential, Pack = 8)]
internal struct NativeMibIpInterfaceTableHeader
{
    public uint NumEntries;
    public NativeMibIpInterfaceRow FirstEntry;
}
