# Windows TUN Controller

Windows TUN Controller is a read-only Windows network observation and audit tool for managing the system-level effects of third-party TUN/VPN clients.

It is **not** a VPN service, proxy provider, tunnel implementation, or packet-forwarding engine. Third-party VPN software remains responsible for tunnel creation and data transport.

## Current implementation

The .NET 10 CLI currently collects:

- Network adapters, interface state, addresses, gateways and DNS configuration.
- IPv4/IPv6 route tables through GetIpForwardTable2.
- IPv4/IPv6 interface metrics through GetIpInterfaceTable.
- Route/interface metric association using address family, interface LUID and interface index.
- Optional GetBestRoute2 queries for explicitly supplied destination addresses. These are interface-constrained queries, not a claim of one global route winner.
- An internal NetworkChangeMonitor that registers read-only route and interface change notifications and cancels both registrations safely; it is not yet integrated into a long-running watch command.

The native ABI is currently verified for x64. Unsupported architectures are reported as unsupported rather than parsed using guessed layouts.

## Safety boundary

The current implementation is read-only:

- It does not add, delete or modify routes.
- It does not change DNS or interface configuration.
- It does not install a TUN or WFP driver.
- It does not capture or forward third-party tunnel packets.

The tool observes and reports network state; it does not claim to prevent every action performed by third-party drivers, WFP filters or VPN services.

## Build and run

Requires the .NET 10 SDK.

```powershell
dotnet build
dotnet test

# Write a read-only network snapshot
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --output .\snapshot.json

# Query best routes to explicit destinations on every matching interface
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --best-route 127.0.0.1 --best-route ::1

# Restrict those queries to one interface index
dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --interface-index 1 --best-route 127.0.0.1 --best-route ::1

# Watch network changes and append baseline/diff JSONL records until Ctrl+C
 dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --watch --output .\network-watch.jsonl

# Run a bounded watch session (useful for diagnostics and smoke tests)
 dotnet run --project src/WindowsTunController.Audit/WindowsTunController.Audit.csproj -- --watch --watch-for-seconds 30 --output .\network-watch.jsonl
```

Without --best-route, no GetBestRoute2 query is made. If --best-route is supplied without --interface-index, the tool evaluates the destination separately for each interface in the matching address family. Failed per-interface queries remain visible as errors and can cause a partial coverage status. Watch mode registers route/interface notifications, coalesces queued signals, re-collects snapshots outside the native callbacks, and appends a baseline plus JSONL diffs. It does not modify network state.

## Verification status

GitHub Actions has verified the native ABI probe, C# Marshal layout contract, read-only route/metric collection, route/interface metric joins, interface-constrained GetBestRoute2 loopback queries, and route/interface notification registration plus cancellation on a Windows Server 2025 x64 runner.

This is not Windows 10/11 desktop acceptance. Real Windows 10/11 hardware and third-party VPN/TUN scenarios remain outstanding.

## Remaining P0 work

- Investigate GetBestRoute2 ERROR_INVALID_PARAMETER results on some non-loopback interfaces.
- Validate actual route/interface change callbacks against naturally occurring Windows and third-party VPN/TUN events; current CI smoke verifies bounded watch startup, baseline output and clean cancellation, not a forced network change.
- Add read-only WFP inventory.
- Add before/after snapshot comparison and stable change tracking.
- Run the full Windows 10/11 desktop test matrix, including VPN start/stop, forced exit, network switching, DHCP, sleep/resume, IPv4/IPv6 and DNS changes.

Do not move to conflict remediation or active system changes until the read-only P0 acceptance criteria and safety review are complete.
