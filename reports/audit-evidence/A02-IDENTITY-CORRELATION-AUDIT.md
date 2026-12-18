# A-02 Service / Process / Device Instance / Driver Identity Audit

- Repository: `czp3200-code/Windows-TUN-Controller`
- Branch: `feature/native-diagnostics-collector`
- PR: `#8` (Draft; not merged)
- Audited source commit: `5fd8515bc314b1f60935f0e6132a8576b35c9b9a`
- Audit type: read-only source and WMI schema review
- Code changes in this audit: none

## 1. Current collection

`DiagnosticsBundleCollector.cs` currently writes independent WMI result sets:

| Output | WMI class | Selected identity fields | Audit result |
|---|---|---|---|
| `runtime/processes.txt` | `Win32_Process` | `ProcessId`, `ParentProcessId`, executable path, command line | PID exists, but no process creation time |
| `runtime/services.txt` | `Win32_Service` | `Name`, display name, state, start mode, start name, path | `ProcessId` is omitted |
| `drivers/system-drivers.txt` | `Win32_SystemDriver` | `Name`, display name, state, start mode, path, service type | Heuristic name filter; no PnP association |
| `drivers/signed-pnp-drivers.txt` | `Win32_PnPSignedDriver` | device name, manufacturer, provider, version/date, INF, signed flag, signer | `DeviceID` is omitted |
| `network/network-adapters.txt` | `Win32_NetworkAdapter` | name, connection fields, MAC, `PNPDeviceID`, speed | Device instance key exists, but is not joined to other result sets |

The generic `CollectWmi` method serializes each query to a separate JSON array. No explicit relationship graph or join result is currently produced.

## 2. Relationship audit

| Required relationship | Available authoritative key / relationship | Current state |
|---|---|---|
| Network adapter → PnP device instance | `Win32_NetworkAdapter.PNPDeviceID` ↔ `Win32_PnPEntity.DeviceID` | Partial: adapter-side ID only |
| PnP device → signed driver package | `Win32_PnPEntity.DeviceID` ↔ `Win32_PnPSignedDriver.DeviceID` | Missing: signed-driver query omits `DeviceID` |
| PnP device → active system driver | `Win32_SystemDriverPNPEntity` association (`Antecedent` device, `Dependent` driver) | Missing: association class is not queried |
| PnP device → driver service name | `Win32_PnPEntity.Service` ↔ `Win32_SystemDriver.Name` | Missing: PnP entity is not queried |
| Service → process | `Win32_Service.ProcessId` ↔ `Win32_Process.ProcessId` | Missing: service query omits `ProcessId` |
| Process instance → PID generation | `Win32_Process.CreationDate` plus `ProcessId` | Partial: creation time is omitted |

**Finding A02-P1:** the collector inventories these objects separately but cannot currently prove that a particular adapter, PnP device instance, active driver, signed driver package, service, and process belong to one ownership chain.

## 3. False-negative risks

1. The `Win32_NetworkAdapter` query filters to `PhysicalAdapter=True OR NetConnectionID IS NOT NULL`. A virtual adapter with no connection name can be omitted.
2. `Win32_SystemDriver` is filtered by name/display-name substrings such as `tun`, `wintun`, `wireguard`, `tap`, and `ndis`. A driver with a vendor-specific service name can be missed.
3. `Win32_PnPSignedDriver` is filtered by device/provider display-name substrings rather than joined by device instance ID. A valid driver package can be omitted when its display name/provider does not match those terms.
4. The generic WMI normalizer calls `ToString()` for non-array values. Before collecting WMI association references, their runtime representation must be verified and serialized as stable object paths/keys rather than assumed to be useful strings.

## 4. Correct relationship semantics

- Use device instance IDs as the adapter-to-PnP and PnP-to-signed-driver join keys. Preserve the raw values; normalize only for case-insensitive comparison.
- Prefer the documented `Win32_SystemDriverPNPEntity` association for the PnP-device-to-active-driver edge. Treat `Win32_PnPEntity.Service` ↔ `Win32_SystemDriver.Name` as a cross-check, not a substitute for the association.
- Use `Win32_Service.ProcessId` to link user-mode services to `Win32_Process.ProcessId`; include process creation time to reduce PID-reuse ambiguity.
- Allow many services to share one process. Do not force a one-service/one-process mapping.
- Do not invent a user-mode process owner for a kernel driver. A kernel driver’s PnP/driver-service relationship is a different edge; a process association may be `not-applicable`.
- Never infer ownership from display-name or file-path substring similarity alone.
- Preserve raw source records and emit explicit edge status: `verified`, `partial`, `ambiguous`, `missing`, `not-applicable`, or `error`.

## 5. Minimal next implementation boundary

1. Add `ProcessId` to the `Win32_Service` projection and `CreationDate` to the `Win32_Process` projection.
2. Add a targeted `Win32_PnPEntity` projection containing at least `DeviceID`, `Service`, `ClassGuid`, `HardwareID`, `Present`, `Status`, and `ConfigManagerErrorCode`.
3. Add `DeviceID` and the relevant driver/package identity fields to `Win32_PnPSignedDriver`; select/join by device instance ID rather than display-name heuristics.
4. Collect `Win32_SystemDriverPNPEntity` and explicitly serialize its `Antecedent` / `Dependent` references after validating the WMI value representation on Windows.
5. Produce a deterministic correlation result with explicit missing/ambiguous/not-applicable states. Keep source inventories intact.
6. Add pure mapping tests for unmatched IDs, duplicate IDs, multiple services sharing a PID, stopped services/PID 0, missing driver associations, and PID-generation changes. Keep Windows WMI smoke tests read-only.

No service, process, driver, device, adapter, route, DNS, proxy, firewall, or other system configuration is changed by this audit.

## 6. Microsoft schema references

- Win32_Service (documents ProcessId): https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-service
- Win32_PnPEntity (documents DeviceID and Service): https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-pnpentity
- Win32_PnPSignedDriver (documents DeviceID and signed-driver metadata): https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/aa394354(v=vs.85)
- Win32_SystemDriver (system driver for a base service): https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-systemdriver
- Win32_SystemDriverPNPEntity (PnP device ↔ supporting system driver association): https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-systemdriverpnpentity
