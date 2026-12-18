# A-02 Service / Process / Device Instance / Driver Identity Audit

- Repository: `czp3200-code/Windows-TUN-Controller`
- Branch: `feature/native-diagnostics-collector`
- PR: `#8` (Draft; not merged)
- A-01 baseline: `50cba1e079bfdbb714efe200b26c3d7f1ef6ed29`
- A-01 accepted source snapshot: `5fd8515bc314b1f60935f0e6132a8576b35c9b9a`
- A-02 implementation source commit: `153437d25ee359bf103ef898f1d61283a702077f`
- A-02 CI hardening follow-up: `5839ccb2809b8b55bf1b4308e1186578bf3dfdb2`
- A-02 final evidence/report snapshot: `7c290be1733299562e3f078615910f4007887087`
- Audit scope: read-only Windows WMI inventory and deterministic identity correlation.

## 1. Second-round implementation

The following identity fields are now collected:

| Source | Identity fields | Output |
|---|---|---|
| `Win32_Process` | `ProcessId`, `ParentProcessId`, `CreationDate` | `runtime/processes.txt` |
| `Win32_Service` | `Name`, `State`, `ProcessId` | `runtime/services.txt` |
| `Win32_SystemDriver` | `Name`, `State`, `ServiceType`, path metadata | `drivers/system-drivers.txt` |
| `Win32_PnPSignedDriver` | `DeviceID`, `InfName`, signer/provider/version metadata | `drivers/signed-pnp-drivers.txt` |
| `Win32_PnPEntity` | `DeviceID`, `Service`, `ClassGuid`, `HardwareID`, `Present`, `Status`, `ConfigManagerErrorCode` | `drivers/pnp-devices.json` |
| `Win32_SystemDriverPNPEntity` | `Antecedent` and `Dependent` object references, raw paths and extracted keys | `drivers/pnp-system-driver-associations.json` |
| `Win32_NetworkAdapter` | `PNPDeviceID` and adapter identity metadata | `network/network-adapters.txt` |

The prior keyword filters on system drivers and signed PnP drivers were removed. The network-adapter inventory no longer excludes virtual adapters solely because they lack a connection name.

## 2. Deterministic identity graph

`DriverIdentityCorrelator` emits schema version 1 at `drivers/identity-correlation.json`.

Authoritative joins:

1. Adapter `PNPDeviceID` ↔ PnP entity `DeviceID`.
2. PnP entity `DeviceID` ↔ signed driver `DeviceID`.
3. PnP entity / system driver through `Win32_SystemDriverPNPEntity` Antecedent/Dependent object-path keys.
4. PnP entity `Service` ↔ service `Name` as a cross-check.
5. Service `ProcessId` ↔ process `ProcessId`, with `CreationDate` included in the process-instance node identity.

Raw device IDs are preserved. Matching is trimmed and case-insensitive; display names and file-path similarity are not identity keys.

Edge statuses are explicit: `verified`, `partial`, `ambiguous`, `missing`, `not-applicable`, and `error`.

- Multiple exact matches are ambiguous; the collector does not pick one.
- Missing IDs do not fall back to display-name matching.
- Multiple services may point to one process.
- A stopped service with PID 0 is not applicable; a running service with PID 0 is missing.
- A PID with multiple observed process generations is ambiguous.
- Missing process creation time downgrades the edge to partial.
- An unresolved WMI reference prevents a false claim that the device has no driver association.
- Kernel-driver ownership is not fabricated as a user-mode process relationship.

## 3. Tests added

`DriverIdentityCorrelatorTests` covers:

- exact adapter → PnP → signed-driver → system-driver → service → process links;
- missing and duplicate device instance IDs;
- duplicate signed-driver packages and multiple driver associations;
- multiple services sharing one process;
- stopped service / PID 0;
- duplicate process records for a reused PID;
- missing process creation time;
- unresolved native association references, including references whose device key cannot be extracted.

These are pure deterministic mapping tests and do not modify operating-system state.

## 4. Windows native association verification

CI run `50311481597` completed successfully for implementation commit `153437d25ee359bf103ef898f1d61283a702077f`. A stricter follow-up run `50311917736` completed successfully for the workflow hardening commit `5839ccb2809b8b55bf1b4308e1186578bf3dfdb2` and report snapshot `7c290be1733299562e3f078615910f4007887087`.

Observed on the Windows runner during the final native diagnostics bundle smoke test:

- PnP device records: 61
- `Win32_SystemDriverPNPEntity` association records: 44
- resolved Antecedent/Dependent object-path pairs: 44
- identity graph edges: 432
- Windows read-only collection smoke test: passed
- diagnostics bundle / ZIP integrity smoke test: passed
- CI assertion requiring resolved native association keys: passed

This verifies the WMI reference representation and key extraction on the Windows runner. It does not establish a complete real-machine TUN/vendor-driver ownership chain on the user's Windows 11 host.

The run reported one expected environment limitation: the Application event channel was absent on the runner. The collector preserved a header-only CSV and an explicit FAILED manifest/error record; this was not treated as an empty successful event collection.

## 5. Remaining acceptance boundary

- Windows 11 real-machine acceptance is still pending.
- The GitHub Windows runner validates the WMI query and collector behavior, but is not the user's Windows 11 machine.
- No real-machine TUN adapter / vendor driver ownership chain is claimed until it is observed and independently reviewed on that machine.
- No service, process, driver, device, adapter, route, DNS, proxy, firewall, or other system configuration is changed.
- No diagnostic data is uploaded by the collector or CI smoke test.

## 6. Decision

A-02 second-round source implementation and pure mapping tests are present. Both implementation and strict follow-up CI runs passed on Ubuntu and Windows. The Windows runner resolved all 44 returned native driver association pairs. A-02 source/CI acceptance is complete for this round; final real-machine acceptance remains pending until Windows 11 evidence is reviewed.
