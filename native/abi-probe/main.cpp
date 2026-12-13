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
    std::printf("sizeof." #Type "=%zu\\n", sizeof(Type)); \
    std::printf("alignof." #Type "=%zu\\n", alignof(Type))

#define PRINT_OFFSET(Type, Field) \
    std::printf("offsetof." #Type "." #Field "=%zu\\n", offsetof(Type, Field))

int main()
{
    static_assert(std::is_standard_layout_v<MIB_IPFORWARD_ROW2>);
    static_assert(std::is_standard_layout_v<MIB_IPFORWARD_TABLE2>);
    static_assert(std::is_standard_layout_v<MIB_IPINTERFACE_ROW>);
    static_assert(std::is_standard_layout_v<MIB_IPINTERFACE_TABLE>);

    std::printf("pointer.size=%zu\\n", sizeof(void*));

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
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Metric);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Protocol);
    PRINT_OFFSET(MIB_IPFORWARD_ROW2, Origin);

    PRINT_TYPE(MIB_IPFORWARD_TABLE2);
    PRINT_OFFSET(MIB_IPFORWARD_TABLE2, NumEntries);
    PRINT_OFFSET(MIB_IPFORWARD_TABLE2, Table);

    PRINT_TYPE(MIB_IPINTERFACE_ROW);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, Family);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, InterfaceLuid);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, InterfaceIndex);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, Metric);
    PRINT_OFFSET(MIB_IPINTERFACE_ROW, NlMtu);

    PRINT_TYPE(MIB_IPINTERFACE_TABLE);
    PRINT_OFFSET(MIB_IPINTERFACE_TABLE, NumEntries);
    PRINT_OFFSET(MIB_IPINTERFACE_TABLE, Table);

    return 0;
}
