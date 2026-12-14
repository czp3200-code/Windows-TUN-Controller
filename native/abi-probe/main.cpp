#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef WINVER
#define WINVER _WIN32_WINNT
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <cstddef>
#include <cstdio>
#include <type_traits>

#define PRINT_TYPE(Type) \
    std::printf("sizeof." #Type "=%zu\n", sizeof(Type)); \
    std::printf("alignof." #Type "=%zu\n", alignof(Type))

#define PRINT_OFFSET(Type, Field) \
    std::printf("offsetof." #Type "." #Field "=%zu\n", offsetof(Type, Field))

int main()
{
    static_assert(std::is_standard_layout_v<MIB_IPFORWARD_ROW2>);
    static_assert(std::is_standard_layout_v<MIB_IPFORWARD_TABLE2>);
    static_assert(std::is_standard_layout_v<MIB_IPINTERFACE_ROW>);
    static_assert(std::is_standard_layout_v<MIB_IPINTERFACE_TABLE>);

    // This probe runs on the x64 Windows runner. Keep native alignment assumptions
    // explicit instead of merely printing them as informational diagnostics.
    static_assert(sizeof(void*) == 8);
    static_assert(alignof(NET_LUID) == 8);
    static_assert(alignof(SOCKADDR_INET) == 4);
    static_assert(alignof(IP_ADDRESS_PREFIX) == 4);
    static_assert(alignof(MIB_IPFORWARD_ROW2) == 8);
    static_assert(alignof(MIB_IPFORWARD_TABLE2) == 8);
    static_assert(alignof(MIB_IPINTERFACE_ROW) == 8);
    static_assert(alignof(MIB_IPINTERFACE_TABLE) == 8);

    std::printf("pointer.size=%zu\n", sizeof(void*));

    PRINT_TYPE(NET_LUID);
    PRINT_TYPE(SOCKADDR_INET);

    PRINT_TYPE(IP_ADDRESS_PREFIX);
    PRINT_OFFSET(IP_ADDRESS_PREFIX, Prefix);
    PRINT_OFFSET(IP_ADDRESS_PREFIX, PrefixLength);

    PRINT_TYPE(MIB_IPFORWARD_ROW2);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, InterfaceLuid);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, InterfaceIndex);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, DestinationPrefix);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, NextHop);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, SitePrefixLength);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, ValidLifetime);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, PreferredLifetime);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Metric);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Protocol);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Loopback);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, AutoconfigureAddress);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Publish);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Immortal);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Age);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Origin);

    PRINT_TYPE(MIB_IPFORWARD_TABLE2);
    PRINT_OFFSET(MIB_IPFORWARD_TABLE2, NumEntries);
    PRINT_OFFSET(MIB_IPFORWARD_TABLE2, Table);
    std::printf("array.MIB_IPFORWARD_ROW2.stride=%zu\n", sizeof(MIB_IPFORWARD_ROW2));
    static_assert(offsetof(MIB_IPFORWARD_TABLE2, Table) + sizeof(MIB_IPFORWARD_ROW2) == sizeof(MIB_IPFORWARD_TABLE2));

    PRINT_TYPE(MIB_IPINTERFACE_ROW);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, Family);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, InterfaceLuid);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, InterfaceIndex);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, MaxReassemblySize);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, InterfaceIdentifier);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, MinRouterAdvertisementInterval);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, MaxRouterAdvertisementInterval);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, AdvertisingEnabled);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, ForwardingEnabled);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, WeakHostSend);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, WeakHostReceive);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, UseAutomaticMetric);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, UseNeighborUnreachabilityDetection);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, ManagedAddressConfigurationSupported);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, OtherStatefulConfigurationSupported);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, AdvertiseDefaultRoute);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, RouterDiscoveryBehavior);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, DadTransmits);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, BaseReachableTime);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, RetransmitTime);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, PathMtuDiscoveryTimeout);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, LinkLocalAddressBehavior);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, LinkLocalAddressTimeout);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, ZoneIndices);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, SitePrefixLength);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, Metric);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, NlMtu);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, Connected);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, SupportsWakeUpPatterns);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, SupportsNeighborDiscovery);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, SupportsRouterDiscovery);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, ReachableTime);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, TransmitOffload);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, ReceiveOffload);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, DisableDefaultRoutes);

    PRINT_TYPE(MIB_IPINTERFACE_TABLE);
    PRINT_OFFSET(MIB_IPINTERFACE_TABLE, NumEntries);
    PRINT_OFFSET(MIB_IPINTERFACE_TABLE, Table);
    std::printf("array.MIB_IPINTERFACE_ROW.stride=%zu\n", sizeof(MIB_IPINTERFACE_ROW));
    static_assert(offsetof(MIB_IPINTERFACE_TABLE, Table) + sizeof(MIB_IPINTERFACE_ROW) == sizeof(MIB_IPINTERFACE_TABLE));
    PRINT_TYPE(NL_INTERFACE_OFFLOAD_ROD);
    PRINT_TYPE(NL_ROUTE_PROTOCOL);
    PRINT_TYPE(NL_ROUTE_ORIGIN);
    PRINT_TYPE(NL_ROUTER_DISCOVERY_BEHAVIOR);
    PRINT_TYPE(NL_LINK_LOCAL_ADDRESS_BEHAVIOR);
    std::printf("MIB_IPINTERFACE_ROW.ZoneIndices.count=%zu\n",
        sizeof(((MIB_IPINTERFACE_ROW*)nullptr)->ZoneIndices) / sizeof(ULONG));

    return 0;
}
