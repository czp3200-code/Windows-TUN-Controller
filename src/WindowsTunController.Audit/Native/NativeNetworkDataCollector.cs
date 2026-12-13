using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using WindowsTunController.Audit.Models;

namespace WindowsTunController.Audit.Native;

internal sealed class NativeNetworkDataCollector
{
    internal NativeNetworkDataSnapshot Collect(IReadOnlyList<IPAddress>? bestRouteDestinations = null, uint? bestRouteInterfaceIndex = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Native IP Helper collection is supported on Windows only.");
        }

        if (IntPtr.Size != 8)
        {
            var unsupported = new[]
            {
                new CapabilityStatus("ipv4-ipv6-routes", "unsupported", "The native ABI has only been verified for x64."),
                new CapabilityStatus("ipv4-interface-metrics", "unsupported", "The native ABI has only been verified for x64."),
                new CapabilityStatus("ipv6-interface-metrics", "unsupported", "The native ABI has only been verified for x64."),
                new CapabilityStatus(
                    "best-route-query",
                    bestRouteDestinations is { Count: > 0 } ? "unsupported" : "not-requested",
                    "The native ABI has only been verified for x64.")
            };

            return new NativeNetworkDataSnapshot([], [], [], unsupported, []);
        }

        var errors = new List<CollectionError>();
        var ipv4 = ReadInterfaceMetrics(IpHelperNativeMethods.AddressFamilyIpv4, "ipv4");
        var ipv6 = ReadInterfaceMetrics(IpHelperNativeMethods.AddressFamilyIpv6, "ipv6");

        if (ipv4.Error is not null) errors.Add(ipv4.Error);
        if (ipv6.Error is not null) errors.Add(ipv6.Error);

        var interfaceMetrics = ipv4.Rows.Concat(ipv6.Rows).ToArray();
        var metricLookup = new Dictionary<(ushort Family, ulong Luid, uint Index), IpInterfaceMetricSnapshot>();
        foreach (var metric in interfaceMetrics)
        {
            var family = metric.AddressFamily == "ipv4"
                ? IpHelperNativeMethods.AddressFamilyIpv4
                : IpHelperNativeMethods.AddressFamilyIpv6;
            metricLookup.TryAdd((family, metric.InterfaceLuid, metric.InterfaceIndex), metric);
        }

        var routes = ReadRoutes(metricLookup);
        if (routes.Error is not null) errors.Add(routes.Error);

        var bestRouteQueries = QueryBestRoutes(
            bestRouteDestinations,
            interfaceMetrics,
            bestRouteInterfaceIndex,
            out var bestRouteCoverage,
            out var bestRouteErrors);
        errors.AddRange(bestRouteErrors);

        var coverage = new[]
        {
            new CapabilityStatus("ipv4-ipv6-routes", routes.Status, routes.Detail),
            new CapabilityStatus("ipv4-interface-metrics", ipv4.Status, ipv4.Detail),
            new CapabilityStatus("ipv6-interface-metrics", ipv6.Status, ipv6.Detail),
            bestRouteCoverage
        };

        return new NativeNetworkDataSnapshot(
            routes.Rows,
            interfaceMetrics,
            bestRouteQueries,
            coverage,
            errors);
    }

    private static TableReadResult<IpInterfaceMetricSnapshot> ReadInterfaceMetrics(
        ushort family,
        string familyName)
    {
        const string scopePrefix = "ip-interface-table:";
        IntPtr rawTable = IntPtr.Zero;
        uint status;

        try
        {
            status = IpHelperNativeMethods.GetIpInterfaceTable(family, out rawTable);
        }
        catch (EntryPointNotFoundException exception)
        {
            return Unsupported<IpInterfaceMetricSnapshot>($"{scopePrefix}{familyName}", exception);
        }
        catch (DllNotFoundException exception)
        {
            return Unsupported<IpInterfaceMetricSnapshot>($"{scopePrefix}{familyName}", exception);
        }
        catch (Exception exception)
        {
            return Failed<IpInterfaceMetricSnapshot>($"{scopePrefix}{familyName}", exception);
        }

        using var tableHandle = WrapTable(rawTable);

        if (status != 0)
        {
            return Failed<IpInterfaceMetricSnapshot>(
                $"{scopePrefix}{familyName}",
                new Win32Exception(unchecked((int)status), $"GetIpInterfaceTable returned {status}."));
        }

        if (tableHandle is null || tableHandle.IsInvalid)
        {
            return Failed<IpInterfaceMetricSnapshot>(
                $"{scopePrefix}{familyName}",
                new InvalidDataException("GetIpInterfaceTable succeeded without a valid table pointer."));
        }

        try
        {
            var pointer = tableHandle.DangerousGetHandle();
            var count = unchecked((uint)Marshal.ReadInt32(pointer));
            if (count == 0)
            {
                return Empty<IpInterfaceMetricSnapshot>($"{familyName} interface metric table is empty.");
            }

            var nativeRows = ReadRows<NativeMibIpInterfaceRow>(pointer, count, firstEntryOffset: 8);
            var rows = new List<IpInterfaceMetricSnapshot>(nativeRows.Count);
            var rowErrors = new List<string>();

            for (var index = 0; index < nativeRows.Count; index++)
            {
                var row = nativeRows[index];
                if (row.Family != family)
                {
                    rowErrors.Add($"Row {index} reported address family {row.Family}, expected {family}.");
                    continue;
                }

                rows.Add(new IpInterfaceMetricSnapshot(
                    familyName,
                    row.InterfaceLuid.Value,
                    row.InterfaceIndex,
                    row.Metric,
                    row.UseAutomaticMetric != 0,
                    row.NlMtu));
            }

            if (rowErrors.Count > 0)
            {
                var error = new CollectionError(
                    $"{scopePrefix}{familyName}",
                    "InvalidDataException",
                    string.Join(" ", rowErrors));
                return rows.Count == 0
                    ? new TableReadResult<IpInterfaceMetricSnapshot>("error", [], error, error.Message)
                    : new TableReadResult<IpInterfaceMetricSnapshot>("partial", rows, error, error.Message);
            }

            return Collected(rows, $"{rows.Count} {familyName} interface metric rows collected.");
        }
        catch (Exception exception)
        {
            return Failed<IpInterfaceMetricSnapshot>($"{scopePrefix}{familyName}", exception);
        }
    }

    private static TableReadResult<IpRouteSnapshot> ReadRoutes(
        IReadOnlyDictionary<(ushort Family, ulong Luid, uint Index), IpInterfaceMetricSnapshot> metrics)
    {
        const string scope = "ip-forward-table";
        IntPtr rawTable = IntPtr.Zero;
        uint status;

        try
        {
            status = IpHelperNativeMethods.GetIpForwardTable2(
                IpHelperNativeMethods.AddressFamilyUnspecified,
                out rawTable);
        }
        catch (EntryPointNotFoundException exception)
        {
            return Unsupported<IpRouteSnapshot>(scope, exception);
        }
        catch (DllNotFoundException exception)
        {
            return Unsupported<IpRouteSnapshot>(scope, exception);
        }
        catch (Exception exception)
        {
            return Failed<IpRouteSnapshot>(scope, exception);
        }

        using var tableHandle = WrapTable(rawTable);

        if (status != 0)
        {
            return Failed<IpRouteSnapshot>(
                scope,
                new Win32Exception(unchecked((int)status), $"GetIpForwardTable2 returned {status}."));
        }

        if (tableHandle is null || tableHandle.IsInvalid)
        {
            return Failed<IpRouteSnapshot>(
                scope,
                new InvalidDataException("GetIpForwardTable2 succeeded without a valid table pointer."));
        }

        try
        {
            var pointer = tableHandle.DangerousGetHandle();
            var count = unchecked((uint)Marshal.ReadInt32(pointer));
            if (count == 0)
            {
                return Empty<IpRouteSnapshot>("The IPv4/IPv6 route table is empty.");
            }

            var nativeRows = ReadRows<NativeMibIpForwardRow2>(pointer, count, firstEntryOffset: 8);
            var rows = new List<IpRouteSnapshot>(nativeRows.Count);
            var rowErrors = new List<string>();

            for (var index = 0; index < nativeRows.Count; index++)
            {
                try
                {
                    var row = nativeRows[index];
                    var family = row.DestinationPrefix.Prefix.Family;
                    metrics.TryGetValue(
                        (family, row.InterfaceLuid.Value, row.InterfaceIndex),
                        out var interfaceMetric);
                    rows.Add(ProjectRoute(row, interfaceMetric));
                }
                catch (Exception exception)
                {
                    rowErrors.Add($"Route row {index}: {exception.GetType().Name}: {exception.Message}");
                }
            }

            if (rowErrors.Count > 0)
            {
                var error = new CollectionError(scope, "InvalidDataException", string.Join(" ", rowErrors));
                return rows.Count == 0
                    ? new TableReadResult<IpRouteSnapshot>("error", [], error, error.Message)
                    : new TableReadResult<IpRouteSnapshot>("partial", rows, error, error.Message);
            }

            return Collected(rows, $"{rows.Count} IPv4/IPv6 route rows collected.");
        }
        catch (Exception exception)
        {
            return Failed<IpRouteSnapshot>(scope, exception);
        }
    }

    private static IReadOnlyList<BestRouteQuerySnapshot> QueryBestRoutes(
        IReadOnlyList<IPAddress>? destinations,
        IReadOnlyList<IpInterfaceMetricSnapshot> interfaces,
        uint? interfaceIndexFilter,
        out CapabilityStatus coverage,
        out List<CollectionError> errors)
    {
        errors = [];
        if (destinations is null || destinations.Count == 0)
        {
            coverage = new CapabilityStatus("best-route-query", "not-requested", "No destination address was supplied.");
            return [];
        }

        var results = new List<BestRouteQuerySnapshot>();
        foreach (var destination in destinations)
        {
            var familyName = destination.AddressFamily switch
            {
                AddressFamily.InterNetwork => "ipv4",
                AddressFamily.InterNetworkV6 => "ipv6",
                _ => throw new ArgumentException("Only IPv4 and IPv6 destinations are supported.", nameof(destinations))
            };

            var familyInterfaces = interfaces
                .Where(item => item.AddressFamily == familyName &&
                    (interfaceIndexFilter is null || item.InterfaceIndex == interfaceIndexFilter.Value))
                .ToArray();

            if (familyInterfaces.Length == 0)
            {
                results.Add(new BestRouteQuerySnapshot(
                    destination.ToString(),
                    familyName,
                    "no-interface",
                    0,
                    0,
                    "empty",
                    null,
                    null,
                    null,
                    "No interface metric row is available for this address family."));
                continue;
            }

            foreach (var networkInterface in familyInterfaces)
            {
                var scope = $"get-best-route2:{destination}:{networkInterface.InterfaceIndex}";
                NativeSockaddrInet nativeDestination;
                try
                {
                    nativeDestination = ToSockaddrInet(destination);
                }
                catch (Exception exception)
                {
                    errors.Add(ToError(scope, exception));
                    results.Add(new BestRouteQuerySnapshot(
                        destination.ToString(), familyName, "interface-luid+index",
                        networkInterface.InterfaceLuid, networkInterface.InterfaceIndex,
                        "error", null, null, null, exception.Message));
                    continue;
                }

                uint status;
                NativeMibIpForwardRow2 bestRoute;
                NativeSockaddrInet bestSourceAddress;
                try
                {
                    var interfaceLuid = new NativeNetLuid { Value = networkInterface.InterfaceLuid };
                    status = IpHelperNativeMethods.GetBestRoute2(
                        ref interfaceLuid,
                        networkInterface.InterfaceIndex,
                        IntPtr.Zero,
                        ref nativeDestination,
                        0,
                        out bestRoute,
                        out bestSourceAddress);
                }
                catch (EntryPointNotFoundException exception)
                {
                    errors.Add(ToError(scope, exception));
                    results.Add(new BestRouteQuerySnapshot(
                        destination.ToString(), familyName, "interface-luid+index",
                        networkInterface.InterfaceLuid, networkInterface.InterfaceIndex,
                        "unsupported", null, null, null, exception.Message));
                    continue;
                }
                catch (DllNotFoundException exception)
                {
                    errors.Add(ToError(scope, exception));
                    results.Add(new BestRouteQuerySnapshot(
                        destination.ToString(), familyName, "interface-luid+index",
                        networkInterface.InterfaceLuid, networkInterface.InterfaceIndex,
                        "unsupported", null, null, null, exception.Message));
                    continue;
                }
                catch (Exception exception)
                {
                    errors.Add(ToError(scope, exception));
                    results.Add(new BestRouteQuerySnapshot(
                        destination.ToString(), familyName, "interface-luid+index",
                        networkInterface.InterfaceLuid, networkInterface.InterfaceIndex,
                        "error", null, null, null, exception.Message));
                    continue;
                }

                if (status != 0)
                {
                    var exception = new Win32Exception(
                        unchecked((int)status),
                        $"GetBestRoute2 returned {status} for interface {networkInterface.InterfaceIndex}.");
                    var resultStatus = status == 50 ? "unsupported" : "error";
                    errors.Add(ToError(scope, exception));
                    results.Add(new BestRouteQuerySnapshot(
                        destination.ToString(), familyName, "interface-luid+index",
                        networkInterface.InterfaceLuid, networkInterface.InterfaceIndex,
                        resultStatus, null, null, status, exception.Message));
                    continue;
                }

                try
                {
                    if (bestRoute.InterfaceIndex != networkInterface.InterfaceIndex ||
                        bestRoute.InterfaceLuid.Value != networkInterface.InterfaceLuid)
                    {
                        throw new InvalidDataException("GetBestRoute2 returned a route for a different interface than the requested interface.");
                    }

                    var sourceAddress = ToIpAddress(bestSourceAddress);
                    if (sourceAddress.AddressFamily != destination.AddressFamily)
                    {
                        throw new InvalidDataException("GetBestRoute2 returned a best source address with a different address family.");
                    }

                    var selectedRoute = ProjectRoute(bestRoute, networkInterface);
                    results.Add(new BestRouteQuerySnapshot(
                        destination.ToString(),
                        familyName,
                        "interface-luid+index",
                        networkInterface.InterfaceLuid,
                        networkInterface.InterfaceIndex,
                        "collected",
                        sourceAddress.ToString(),
                        selectedRoute,
                        null,
                        null));
                }
                catch (Exception exception)
                {
                    errors.Add(ToError(scope, exception));
                    results.Add(new BestRouteQuerySnapshot(
                        destination.ToString(), familyName, "interface-luid+index",
                        networkInterface.InterfaceLuid, networkInterface.InterfaceIndex,
                        "error", null, null, null, exception.Message));
                }
            }
        }

        var successCount = results.Count(item => item.Status == "collected");
        var detail = $"{successCount} of {results.Count} interface-constrained route queries succeeded for {destinations.Count} destination(s).";
        var statusSummary = successCount == results.Count
            ? "collected"
            : successCount > 0
                ? "partial"
                : results.All(item => item.Status == "empty")
                    ? "empty"
                    : results.All(item => item.Status == "unsupported")
                        ? "unsupported"
                        : "error";

        coverage = new CapabilityStatus("best-route-query", statusSummary, detail);
        return results;
    }

    private static IpRouteSnapshot ProjectRoute(
        NativeMibIpForwardRow2 row,
        IpInterfaceMetricSnapshot? interfaceMetric)
    {
        var family = row.DestinationPrefix.Prefix.Family;
        ValidatePrefixLength(family, row.DestinationPrefix.PrefixLength);
        var familyName = GetFamilyName(family);
        var destination = ToIpAddress(row.DestinationPrefix.Prefix);
        var nextHop = ToIpAddress(row.NextHop);

        if (destination.AddressFamily != nextHop.AddressFamily)
        {
            throw new InvalidDataException("Destination prefix and next-hop address families differ.");
        }

        return new IpRouteSnapshot(
            familyName,
            $"{destination}/{row.DestinationPrefix.PrefixLength}",
            nextHop.ToString(),
            row.InterfaceLuid.Value,
            row.InterfaceIndex,
            row.SitePrefixLength,
            row.ValidLifetime,
            row.PreferredLifetime,
            row.Metric,
            row.Protocol,
            row.Loopback != 0,
            row.AutoconfigureAddress != 0,
            row.Publish != 0,
            row.Immortal != 0,
            row.Age,
            row.Origin,
            interfaceMetric?.Metric,
            ComputeCombinedMetric(row.Metric, interfaceMetric?.Metric));
    }

    internal static IPAddress ToIpAddress(NativeSockaddrInet address)
    {
        switch (address.Family)
        {
            case IpHelperNativeMethods.AddressFamilyIpv4:
            {
                Span<byte> bytes = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(bytes, address.AddressOrFlowInfo);
                return new IPAddress(bytes);
            }
            case IpHelperNativeMethods.AddressFamilyIpv6:
            {
                Span<byte> bytes = stackalloc byte[16];
                BinaryPrimitives.WriteUInt32LittleEndian(bytes[0..4], address.AddressPart0);
                BinaryPrimitives.WriteUInt32LittleEndian(bytes[4..8], address.AddressPart1);
                BinaryPrimitives.WriteUInt32LittleEndian(bytes[8..12], address.AddressPart2);
                BinaryPrimitives.WriteUInt32LittleEndian(bytes[12..16], address.AddressPart3);
                return new IPAddress(bytes, address.ScopeId);
            }
            default:
                throw new InvalidDataException($"Unsupported native address family: {address.Family}.");
        }
    }

    internal static NativeSockaddrInet ToSockaddrInet(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork && bytes.Length == 4)
        {
            return new NativeSockaddrInet
            {
                Family = IpHelperNativeMethods.AddressFamilyIpv4,
                AddressOrFlowInfo = BinaryPrimitives.ReadUInt32LittleEndian(bytes)
            };
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6 && bytes.Length == 16)
        {
            var scopeId = address.ScopeId;
            if (scopeId < 0 || scopeId > uint.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(address), "IPv6 scope ID does not fit the Windows SOCKADDR_INET field.");
            }

            return new NativeSockaddrInet
            {
                Family = IpHelperNativeMethods.AddressFamilyIpv6,
                AddressPart0 = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(0, 4)),
                AddressPart1 = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4, 4)),
                AddressPart2 = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(8, 4)),
                AddressPart3 = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(12, 4)),
                ScopeId = (uint)scopeId
            };
        }

        throw new ArgumentException("Only IPv4 and IPv6 destination addresses are supported.", nameof(address));
    }

    internal static void ValidatePrefixLength(ushort family, byte prefixLength)
    {
        var maximumPrefixLength = family switch
        {
            IpHelperNativeMethods.AddressFamilyIpv4 => 32,
            IpHelperNativeMethods.AddressFamilyIpv6 => 128,
            _ => throw new InvalidDataException($"Unsupported native route address family: {family}.")
        };

        if (prefixLength > maximumPrefixLength)
        {
            throw new InvalidDataException(
                $"Route prefix length {prefixLength} exceeds the maximum {maximumPrefixLength} for address family {family}.");
        }
    }

    internal static ulong? ComputeCombinedMetric(uint routeMetricOffset, uint? interfaceMetric) =>
        routeMetricOffset == uint.MaxValue || interfaceMetric is null
            ? null
            : (ulong)routeMetricOffset + interfaceMetric.Value;

    private static string GetFamilyName(ushort family) => family switch
    {
        IpHelperNativeMethods.AddressFamilyIpv4 => "ipv4",
        IpHelperNativeMethods.AddressFamilyIpv6 => "ipv6",
        _ => throw new InvalidDataException($"Unsupported route address family: {family}.")
    };

    private static List<T> ReadRows<T>(IntPtr table, uint count, int firstEntryOffset)
        where T : struct
    {
        if (count > int.MaxValue)
        {
            throw new InvalidDataException($"Native table entry count is too large: {count}.");
        }

        var rowSize = Marshal.SizeOf<T>();
        var baseAddress = table.ToInt64();
        var rows = new List<T>((int)count);

        for (var index = 0; index < (int)count; index++)
        {
            var offset = checked((long)firstEntryOffset + (long)index * rowSize);
            var rowAddress = new IntPtr(checked(baseAddress + offset));
            rows.Add(Marshal.PtrToStructure<T>(rowAddress));
        }

        return rows;
    }

    private static SafeMibTableHandle? WrapTable(IntPtr pointer) =>
        pointer == IntPtr.Zero ? null : new SafeMibTableHandle(pointer);

    private static TableReadResult<T> Collected<T>(IReadOnlyList<T> rows, string detail) =>
        new("collected", rows, null, detail);

    private static TableReadResult<T> Empty<T>(string detail) =>
        new("empty", [], null, detail);

    private static TableReadResult<T> Unsupported<T>(string scope, Exception exception) =>
        new("unsupported", [], ToError(scope, exception), exception.Message);

    private static TableReadResult<T> Failed<T>(string scope, Exception exception) =>
        new("error", [], ToError(scope, exception), exception.Message);

    private static CollectionError ToError(string scope, Exception exception) =>
        new(scope, exception.GetType().FullName ?? exception.GetType().Name, exception.Message);

    private sealed record TableReadResult<T>(
        string Status,
        IReadOnlyList<T> Rows,
        CollectionError? Error,
        string Detail);
}

internal sealed record NativeNetworkDataSnapshot(
    IReadOnlyList<IpRouteSnapshot> Routes,
    IReadOnlyList<IpInterfaceMetricSnapshot> InterfaceMetrics,
    IReadOnlyList<BestRouteQuerySnapshot> BestRouteQueries,
    IReadOnlyList<CapabilityStatus> Coverage,
    IReadOnlyList<CollectionError> Errors);
