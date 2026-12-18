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
    internal static extern uint ConvertInterfaceGuidToLuid(ref Guid interfaceGuid, out NativeNetLuid interfaceLuid);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint ConvertInterfaceLuidToIndex(ref NativeNetLuid interfaceLuid, out uint interfaceIndex);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint GetBestRoute2(
        ref NativeNetLuid interfaceLuid,
        uint interfaceIndex,
        IntPtr sourceAddress,
        ref NativeSockaddrInet destinationAddress,
        uint addressSortOptions,
        out NativeMibIpForwardRow2 bestRoute,
        out NativeSockaddrInet bestSourceAddress);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    internal delegate void IpForwardChangeCallback(
        IntPtr callerContext,
        IntPtr row,
        int notificationType);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    internal delegate void IpInterfaceChangeCallback(
        IntPtr callerContext,
        IntPtr row,
        int notificationType);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint NotifyRouteChange2(
        ushort family,
        IpForwardChangeCallback callback,
        IntPtr callerContext,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification,
        out IntPtr notificationHandle);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint NotifyIpInterfaceChange(
        ushort family,
        IpInterfaceChangeCallback callback,
        IntPtr callerContext,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification,
        out IntPtr notificationHandle);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint CancelMibChangeNotify2(IntPtr notificationHandle);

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
