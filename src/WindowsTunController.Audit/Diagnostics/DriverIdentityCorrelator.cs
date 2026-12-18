namespace WindowsTunController.Audit.Diagnostics;

public sealed record AdapterIdentityInput(string Name, string? DeviceId);
public sealed record PnpDeviceIdentityInput(string DeviceId, string? ServiceName);
public sealed record SignedDriverIdentityInput(string DeviceId, string? DeviceName, string? InfName);
public sealed record SystemDriverIdentityInput(string Name);
public sealed record DriverAssociationIdentityInput(string? DeviceId, string? DriverName, string ReferenceStatus = "resolved");
public sealed record ServiceIdentityInput(string Name, uint ProcessId, string State);
public sealed record ProcessIdentityInput(uint ProcessId, string? CreationDate);
public sealed record IdentityCorrelationEdge(string Source, string Target, string Status, string Basis);
public sealed record IdentityCorrelationResult(int SchemaVersion, IReadOnlyList<IdentityCorrelationEdge> Edges);

/// <summary>
/// Builds deterministic identity edges only from documented keys. Display names and paths
/// are deliberately excluded from matching. Input records remain independently available.
/// </summary>
public static class DriverIdentityCorrelator
{
    public static IdentityCorrelationResult Resolve(
        IEnumerable<AdapterIdentityInput> adapters,
        IEnumerable<PnpDeviceIdentityInput> devices,
        IEnumerable<SignedDriverIdentityInput> signedDrivers,
        IEnumerable<SystemDriverIdentityInput> systemDrivers,
        IEnumerable<DriverAssociationIdentityInput> associations,
        IEnumerable<ServiceIdentityInput> services,
        IEnumerable<ProcessIdentityInput> processes)
    {
        var adapterRows = adapters.ToArray();
        var deviceRows = devices.ToArray();
        var signedRows = signedDrivers.ToArray();
        var systemRows = systemDrivers.ToArray();
        var associationRows = associations.ToArray();
        var serviceRows = services.ToArray();
        var processRows = processes.ToArray();
        var edges = new List<IdentityCorrelationEdge>();
        var unresolvedAssociationWithoutDeviceKey = associationRows.Any(x =>
            string.IsNullOrWhiteSpace(x.DeviceId) && !string.Equals(x.ReferenceStatus, "resolved", StringComparison.Ordinal));

        foreach (var adapter in adapterRows.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
        {
            var matches = Match(deviceRows, adapter.DeviceId, x => x.DeviceId);
            var source = string.IsNullOrWhiteSpace(adapter.DeviceId)
                ? "network-adapter:" + adapter.Name : "network-adapter:" + adapter.DeviceId;
            var target = matches.Length == 1 ? "pnp-device:" + matches[0].DeviceId : "pnp-device";
            var status = matches.Length == 1 ? "verified" : matches.Length == 0 ? "missing" : "ambiguous";
            edges.Add(BuildEdge(source, target, status,
                "Win32_NetworkAdapter.PNPDeviceID = Win32_PnPEntity.DeviceID"));
        }

        foreach (var device in deviceRows.OrderBy(x => x.DeviceId, StringComparer.OrdinalIgnoreCase))
        {
            var signedMatches = Match(signedRows, device.DeviceId, x => x.DeviceId);
            var signedTarget = signedMatches.Length == 1
                ? "signed-driver:" + signedMatches[0].DeviceId + ":" + (signedMatches[0].InfName ?? "inf-unknown")
                : "signed-driver";
            var signedStatus = signedMatches.Length == 1 ? "verified"
                : signedMatches.Length == 0 ? "missing" : "ambiguous";
            edges.Add(BuildEdge("pnp-device:" + device.DeviceId, signedTarget, signedStatus,
                "Win32_PnPEntity.DeviceID = Win32_PnPSignedDriver.DeviceID"));

            var associationMatches = associationRows
                .Where(x => Same(x.DeviceId, device.DeviceId))
                .ToArray();
            if (associationMatches.Length == 1 &&
                !string.Equals(associationMatches[0].ReferenceStatus, "resolved", StringComparison.Ordinal))
            {
                edges.Add(new IdentityCorrelationEdge("pnp-device:" + device.DeviceId, "system-driver",
                    "partial", "WMI association reference could not be fully resolved."));
            }
            else
            {
                var driverNames = associationMatches.Select(x => x.DriverName)
                    .Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                var validDrivers = driverNames.Where(name => Match(systemRows, name, x => x.Name).Length == 1).ToArray();
                var status = associationMatches.Length == 0
                    ? unresolvedAssociationWithoutDeviceKey ? "partial" : "missing"
                    : associationMatches.Length > 1 || driverNames.Length > 1 ? "ambiguous"
                    : validDrivers.Length == 1 ? "verified" : "missing";
                edges.Add(new IdentityCorrelationEdge("pnp-device:" + device.DeviceId,
                    validDrivers.Length == 1 ? "system-driver:" + validDrivers[0] : "system-driver",
                    status, "Win32_SystemDriverPNPEntity Antecedent/Dependent object-path keys"));
            }

            if (!string.IsNullOrWhiteSpace(device.ServiceName))
            {
                var serviceMatches = Match(serviceRows, device.ServiceName, x => x.Name);
                edges.Add(BuildEdge("pnp-device:" + device.DeviceId,
                    serviceMatches.Length == 1 ? "service:" + serviceMatches[0].Name : "service:" + device.ServiceName,
                    serviceMatches.Length == 1 ? "verified" : serviceMatches.Length == 0 ? "missing" : "ambiguous",
                    "Win32_PnPEntity.Service = Win32_Service.Name (cross-check)"));
            }
        }

        foreach (var service in serviceRows.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (service.ProcessId == 0)
            {
                var status = string.Equals(service.State, "Stopped", StringComparison.OrdinalIgnoreCase)
                    ? "not-applicable" : "missing";
                edges.Add(new IdentityCorrelationEdge("service:" + service.Name, "process",
                    status, "Win32_Service.ProcessId is zero."));
                continue;
            }

            var matches = processRows.Where(x => x.ProcessId == service.ProcessId).ToArray();
            var edgeStatus = matches.Length == 0 ? "missing" : matches.Length > 1 ? "ambiguous"
                : string.IsNullOrWhiteSpace(matches[0].CreationDate) ? "partial" : "verified";
            var target = matches.Length == 1
                ? "process:" + service.ProcessId + ":" + (matches[0].CreationDate ?? "creation-time-missing")
                : "process:" + service.ProcessId;
            edges.Add(new IdentityCorrelationEdge("service:" + service.Name, target, edgeStatus,
                "Win32_Service.ProcessId = Win32_Process.ProcessId; CreationDate identifies the observed PID generation."));
        }

        return new IdentityCorrelationResult(1, edges
            .OrderBy(x => x.Source, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => x.Target, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => x.Status, StringComparer.Ordinal)
            .ToArray());
    }

    private static IdentityCorrelationEdge BuildEdge(string source, string target, string status, string basis) =>
        new(source, target, status, basis);

    private static T[] Match<T>(IEnumerable<T> rows, string? key, Func<T, string> selector) =>
        string.IsNullOrWhiteSpace(key) ? [] :
        rows.Where(row => Same(selector(row), key)).ToArray();

    private static bool Same(string? left, string? right) =>
        !string.IsNullOrWhiteSpace(left) && !string.IsNullOrWhiteSpace(right) &&
        string.Equals(left.Trim(), right.Trim(), StringComparison.OrdinalIgnoreCase);
}
