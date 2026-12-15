# Windows 11 Desktop Read-Only Acceptance Report

- **Report date:** 2026-12-15
- **Repository:** `czp3200-code/Windows-TUN-Controller`
- **Tested source revision:** `68d7083ef7f8692316c00d26d38d93f475d387ae`
- **Working branch at test time:** `pr-7-acceptance`
- **Remote branch corresponding to the tested revision:** `work/provider-host-foundation`
- **Acceptance scope:** Read-only desktop observation and TUN-path diagnostics only
- **Overall status:** **Partial desktop acceptance; not a full production acceptance**

## 1. Executive summary

A real Windows 11 desktop run produced successful evidence for:

1. Release build and CLI startup/help in an isolated temporary Git worktree.
2. Read-only collection of adapters, addresses, DNS, IPv4/IPv6 routes and interface metrics.
3. Basic reachability to the TUN gateway and a destination resolved through the TUN client.
4. Interface-constrained `GetBestRoute2` queries on the TUN interface.
5. A bounded 15-second read-only watch session, baseline output, clean stop and zero reported callback errors.
6. Read-only inspection of Windows Firewall profile and service state.

The run did **not** demonstrate a real route/interface change being observed by Watch. The Watch output contained only its baseline record. WFP inventory remains unimplemented. Therefore, these results do not establish full Windows desktop acceptance, complete event-notification acceptance, or production readiness.

## 2. Test environment

| Item | Observed value |
|---|---|
| OS | Windows 11 Pro, build 22621 (`10.0.22621`) |
| Architecture / runtime | Windows x64; .NET SDK `10.0.405`; target framework `net10.0` |
| Tested source revision | `68d7083ef7f8692316c00d26d38d93f475d387ae` |
| Test worktree | `%TEMP%\Windows-TUN-Audit-6817083` |
| Audit project | `src\WindowsTunController.Audit\WindowsTunController.Audit.csproj` |
| TUN adapter | Bujiasu / Meta Tunnel, interface index 42 |
| Physical Wi-Fi adapter | Realtek 8851BE WiFi 6 PCI-E NIC, interface index 15 |
| Wi-Fi IPv4 | `192.168.0.109/24`, gateway `192.168.0.1` |
| TUN IPv4 | `198.18.0.1/30`, gateway/DNS `198.18.0.2` |
| TUN IPv6 | `fdfe:dcba:9876::1/126`, gateway/DNS `fdfe:dcba:9876::2` |
| TUN MTU / reported link speed | 9000 / 100 Gbps |

The above adapter values are observations from this test session only; they are not configuration recommendations.

## 3. Build and CLI verification

The Audit project was built in a temporary Git worktree rather than reusing the repository's existing `obj` directories. This avoided the earlier duplicate generated-assembly-attribute issue caused by placing intermediate output under the repository.

- Release build: **passed**, exit code 0.
- CLI `--help`: **passed**, exit code 0.
- CLI exposed the expected read-only snapshot, `--best-route`, `--interface-index`, `--watch` and `--watch-for-seconds` arguments.

Tested assembly:

`%TEMP%\Windows-TUN-Audit-6817083\src\WindowsTunController.Audit\bin\Release\net10.0\WindowsTunController.Audit.dll`

## 4. Read-only network snapshot

The Audit snapshot completed without collector errors.

| Collected item | Result |
|---|---:|
| IPv4 + IPv6 route rows | 54 |
| IPv4 interface metrics | 8 |
| IPv6 interface metrics | 8 |
| Collector errors | 0 |
| TUN adapter detected | Yes |
| Wi-Fi adapter detected | Yes |

The snapshot identified the TUN and Wi-Fi interfaces, addresses, gateways, DNS settings and MTU. This verifies the observed snapshot collection path for this machine and session; it does not establish complete coverage of every Windows networking subsystem.

## 5. Basic TUN connectivity

The following commands returned successful results during the session:

| Check | Observed result |
|---|---|
| `Test-NetConnection 198.18.0.2` | Ping succeeded |
| `Test-NetConnection 198.18.0.2 -Port 53` | TCP succeeded via Bujiasu; source `198.18.0.1` |
| `Test-NetConnection github.com -Port 443` | TCP succeeded; resolved destination `198.18.0.10`; via Bujiasu; source `198.18.0.1` |
| `Resolve-DnsName github.com -DnsOnly` | Returned A record `198.18.0.10` |

These are point-in-time connectivity observations. They do not prove that all host traffic, all protocols, or all destinations use the TUN interface.

## 6. GetBestRoute2 results

### 6.1 Unrestricted per-interface query pass

The first query covered two destinations across matching interfaces:

- Capability status: `partial`.
- Successful interface-constrained queries: 4 of 16.
- The remaining 12 queries returned Win32 error 1231 on other interfaces.

For the two interfaces relevant to this scenario, results were collected:

| Destination | Interface | Source address | Selected route | Next hop | Combined metric |
|---|---|---|---|---|---:|
| `198.18.0.2` | Bujiasu, ifIndex 42 | `198.18.0.1` | `198.18.0.0/30` | `0.0.0.0` | 256 |
| `198.18.0.2` | Wi-Fi, ifIndex 15 | `192.168.0.109` | `0.0.0.0/0` | `192.168.0.1` | 35 |
| `198.18.0.10` | Bujiasu, ifIndex 42 | `198.18.0.1` | `0.0.0.0/0` | `198.18.0.2` | 0 |
| `198.18.0.10` | Wi-Fi, ifIndex 15 | `192.168.0.109` | `0.0.0.0/0` | `192.168.0.1` | 35 |

The 1231 results are recorded as incomplete per-interface coverage. They are not, by themselves, proof of an application defect; an interface may not have a usable route to the requested destination.

### 6.2 TUN-only constrained re-test

A second pass explicitly constrained queries to interface index 42.

- Destination `198.18.0.2`: collected; source `198.18.0.1`; route `198.18.0.0/30`; next hop `0.0.0.0`; combined metric 256.
- Destination `198.18.0.10`: collected; source `198.18.0.1`; default route `0.0.0.0/0`; next hop `198.18.0.2`; combined metric 0.
- Collector errors: 0.
- Process exit code: 0.

**Interpretation boundary:** `GetBestRoute2` was queried with an explicit interface constraint. These results establish the route selected for that interface-constrained query, not one definitive global winner across all Windows routing policy, interface metrics and filters.

## 7. Bounded read-only Watch run

A 15-second Watch session was executed without deliberately changing network state.

Observed console output:

- `Read-only network watch started.`
- `Network callback errors: 0`
- `Read-only network watch stopped.`
- Exit code: 0.
- Output file was created:
  `%TEMP%\Windows-TUN-Watch-20261215-201525\watch.json`

The JSONL output contained one `baseline` record and no `diff` records. The baseline snapshot had no collector errors.

**What passed:** Watch startup, baseline collection/output, bounded wait, clean shutdown and zero reported callback errors.

**What remains unverified:** No real route/interface change occurred during this run, so the end-to-end notification-to-diff path was not demonstrated by a real change event. A zero callback-error count does not substitute for an observed event.

No network disconnect, Wi-Fi toggle, TUN toggle, route edit or other deliberate connectivity disruption was performed.

## 8. Windows Firewall state (read-only query)

The user ran `Get-NetFirewallProfile -PolicyStore ActiveStore` and `Get-Service -Name MpsSvc`. The command completed successfully.

| Profile | Enabled | Default inbound | Default outbound |
|---|---:|---|---|
| Domain | True | Block | Allow |
| Private | False | Block | Allow |
| Public | False | Block | Allow |

| Service | Status | Start type |
|---|---|---|
| `MpsSvc` | Running | Automatic |

This is the observed ActiveStore profile state and service state at query time. It is more precise than the earlier informal description that the firewall was always off: the Private and Public profiles were disabled, while the Domain profile was enabled.

This check did not inspect WFP filter inventory, enumerate third-party WFP callouts, or prove the absence of packet filtering. Windows Firewall profile state and WFP inventory are separate concerns.

## 9. Capability and acceptance matrix

| Area | Status | Evidence / limitation |
|---|---|---|
| Isolated Release build and CLI help | **PASS** | Exit code 0 |
| Read-only adapter/address/DNS/route/metric snapshot | **PASS** | 54 route rows; 8 metrics per address family; no collector errors |
| TUN gateway and DNS-port reachability | **PASS** | Ping and TCP 53 succeeded |
| Sample HTTPS destination via TUN | **PASS** | TCP 443 to `198.18.0.10` succeeded via Bujiasu |
| TUN-constrained Best Route queries | **PASS** | Both explicit destinations collected on ifIndex 42 |
| All-interface Best Route coverage | **PARTIAL** | 4/16 collected; 12 other interface queries returned error 1231 |
| Bounded Watch lifecycle and baseline | **PASS** | 15 seconds; baseline written; clean stop; callback errors 0 |
| Real change notification and diff generation | **NOT YET VERIFIED** | No diff/event record in this run |
| WFP inventory | **NOT IMPLEMENTED** | Explicitly outside the current read-only collector |
| Full Windows 10/11 desktop scenario matrix | **NOT COMPLETE** | VPN/TUN start-stop, forced exit, network switch, DHCP, sleep/resume and broader IPv4/IPv6/DNS scenarios not all exercised |
| Production readiness | **NOT ESTABLISHED** | This report is limited to the observed read-only desktop session |

## 10. Safety and operational constraints observed

During this acceptance session:

- No route, DNS, interface, TUN, proxy or firewall configuration was changed by the Audit tool or by the test procedure.
- No firewall profile was enabled or disabled.
- No route/interface mutation or deliberate network interruption was performed to manufacture a Watch event.
- The old full local-acceptance script was not run.
- Existing repository `bin/obj` directories were not cleaned or overwritten; build output was isolated in a temporary worktree.

Continue to keep the application read-only until the remaining acceptance gaps and safety review are addressed.

## 11. Remaining work (limited to evidence-backed gaps)

1. **Watch event evidence:** In a separately approved, low-risk test window, capture a naturally occurring or otherwise safely controlled route/interface change and verify that a corresponding diff is written. Do not disrupt the user's active connection merely to obtain a green test.
2. **WFP inventory:** Implement and review read-only WFP inventory with explicit coverage and failure reporting. Do not infer WFP state from Windows Firewall profile settings.
3. **Best Route coverage:** Investigate and document the 1231 outcomes on interfaces that were not relevant to the TUN path; distinguish unsupported/no-route cases from collector defects.
4. **Documentation consistency:** The current README says the notification monitor is not integrated into a long-running watch command, while the inspected `Program.cs` on the tested branch contains `--watch` and `RunWatch`. Update the README in a separate documentation change after reviewing the full behavior.
5. **Broader desktop matrix:** Add only the remaining scenarios necessary for the intended release scope, with a rollback/safety plan and without weakening the read-only boundary.

## 12. Final conclusion

The tested Windows 11 machine provides credible, successful evidence for read-only network snapshot collection, basic TUN connectivity, interface-constrained route queries, bounded Watch lifecycle/baseline output, and Firewall profile/service inspection.

The result is **partial desktop acceptance**, not full acceptance. The most important outstanding evidence is a real Watch change event; WFP inventory is not implemented; all-interface Best Route coverage remains partial. No system network configuration change is justified by these results, and no production-readiness claim should be made from this session alone.

---

## Evidence references

The following artifacts/output were reviewed during the session:

- Release build and CLI help output from the isolated temporary worktree.
- Read-only Audit snapshot JSON (54 route rows; no collector errors).
- `BESTroute查询结果.txt` — first all-interface Best Route pass.
- `tun复测结果.txt` — TUN ifIndex 42 constrained re-test.
- `15秒WATCH.txt` — 15-second Watch console output.
- Watch JSONL output at `%TEMP%\Windows-TUN-Watch-20261215-201525\watch.json`.
- PowerShell output for ActiveStore Firewall profiles and `MpsSvc`.

Raw local artifacts are not embedded in this report or committed by this change; retain them separately if byte-for-byte audit evidence is required.
