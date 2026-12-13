using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WindowsTunController.Audit.Native;

internal static class IpHelperNativeMethods
{
    internal const ushort AddressFamilyUnspecified = 0;
    internal const ushort AddressFamilyIpv4 = 2;
    internal const ushort AddressFamilyIpv6 = 23;

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint GetIpInterfaceTable(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint GetBestRoute2(
        ref NativeNetLuid interfaceLuid,
        uint interfaceIndex,
        IntPtr sourceAddress,
        ref NativeSockaddrInet destinationAddress,
        uint addressSortOptions,
        out NativeMibIpForwardRow2 bestRoute,
        out NativeSockaddrInet bestSourceAddress);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern void FreeMibTable(IntPtr memory);
}

internal sealed class SafeMibTableHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal SafeMibTableHandle(IntPtr handle)
        : base(ownsHandle: true)
    {
        SetHandle(handle);
    }

    protected override bool ReleaseHandle()
    {
        IpHelperNativeMethods.FreeMibTable(handle);
        return true;
    }
}
