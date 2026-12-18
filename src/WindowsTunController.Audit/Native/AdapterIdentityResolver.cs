using System.ComponentModel;
using WindowsTunController.Audit.Models;

namespace WindowsTunController.Audit.Native;

internal static class AdapterIdentityResolver
{
    internal delegate uint GuidToLuidNativeCall(ref Guid interfaceGuid, out NativeNetLuid interfaceLuid);
    internal delegate uint LuidToIndexNativeCall(ref NativeNetLuid interfaceLuid, out uint interfaceIndex);

    internal static AdapterIdentitySnapshot Resolve(
        string adapterGuid,
        int? ipv4Index,
        int? ipv6Index,
        IReadOnlyList<IpInterfaceMetricSnapshot> interfaceMetrics) =>
        Resolve(
            adapterGuid,
            ipv4Index,
            ipv6Index,
            interfaceMetrics,
            IpHelperNativeMethods.ConvertInterfaceGuidToLuid,
            IpHelperNativeMethods.ConvertInterfaceLuidToIndex);

    internal static AdapterIdentitySnapshot Resolve(
        string adapterGuid,
        int? ipv4Index,
        int? ipv6Index,
        IReadOnlyList<IpInterfaceMetricSnapshot> interfaceMetrics,
        GuidToLuidNativeCall convertGuidToLuid,
        LuidToIndexNativeCall convertLuidToIndex)
    {
        if (!Guid.TryParse(adapterGuid, out var guid))
            return Failure("invalid-guid", "Adapter ID is not a valid GUID.");

        uint status;
        NativeNetLuid luid;
        try
        {
            status = convertGuidToLuid(ref guid, out luid);
        }
        catch (Exception exception)
        {
            return Failure("guid-to-luid-failed", exception.Message);
        }

        if (status != 0)
            return Failure("guid-to-luid-failed", new Win32Exception(unchecked((int)status)).Message);

        try
        {
            status = convertLuidToIndex(ref luid, out var nativeIndex);
            if (status != 0)
                return new AdapterIdentitySnapshot(luid.Value, null, "luid-to-index-failed",
                    [new Win32Exception(unchecked((int)status)).Message]);

            return ValidateMapped(luid.Value, nativeIndex, ipv4Index, ipv6Index, interfaceMetrics);
        }
        catch (Exception exception)
        {
            return new AdapterIdentitySnapshot(luid.Value, null, "luid-to-index-failed", [exception.Message]);
        }
    }

    internal static AdapterIdentitySnapshot ValidateMapped(
        ulong luid,
        uint nativeIndex,
        int? ipv4Index,
        int? ipv6Index,
        IReadOnlyList<IpInterfaceMetricSnapshot> interfaceMetrics)
    {
        var errors = new List<string>();
        var complete = true;
        var inconsistent = false;

        ValidateFamily("ipv4", ipv4Index, compareNativeIndex: true);
        ValidateFamily("ipv6", ipv6Index, compareNativeIndex: false);

        var resultStatus = inconsistent ? "inconsistent" : complete ? "collected" : "partial";
        return new AdapterIdentitySnapshot(luid, nativeIndex, resultStatus, errors);

        void ValidateFamily(string family, int? managedIndex, bool compareNativeIndex)
        {
            var matches = interfaceMetrics
                .Where(item => item.AddressFamily == family && item.InterfaceLuid == luid)
                .ToArray();

            if (matches.Length == 0)
            {
                complete = false;
                if (managedIndex is not null)
                    errors.Add($"{family}: no native interface-table row was found for the mapped LUID.");
                return;
            }

            if (matches.Length != 1)
            {
                inconsistent = true;
                errors.Add($"{family}: expected one native interface-table row for the mapped LUID, found {matches.Length}.");
                return;
            }

            var nativeFamilyIndex = matches[0].InterfaceIndex;
            if (managedIndex is not null && (uint)managedIndex.Value != nativeFamilyIndex)
            {
                inconsistent = true;
                errors.Add($"{family}: managed Interface Index {managedIndex} does not match native Interface Index {nativeFamilyIndex}.");
            }

            if (compareNativeIndex && nativeIndex != nativeFamilyIndex)
            {
                inconsistent = true;
                errors.Add($"LUID conversion Interface Index {nativeIndex} does not match the IPv4 native Interface Index {nativeFamilyIndex}.");
            }
        }
    }

    private static AdapterIdentitySnapshot Failure(string status, string message) =>
        new(null, null, status, [message]);
}

internal sealed record AdapterIdentitySnapshot(
    ulong? InterfaceLuid,
    uint? NativeInterfaceIndex,
    string Status,
    IReadOnlyList<string> Errors);
