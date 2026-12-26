# simaptic-pack-tool-nmap

A Simaptic CE tool plugin that runs **nmap on the Simaptic server**, forcing its
traffic through a chosen beacon's inline SOCKS v2 proxy. The server has no
other route into the target network — the beacon is the pivot.

Requires **Simaptic CE 1.0.0 or later** (the server tool runner). On an older
core the plugin refuses to load with a clear message.

## Prerequisites (on the server)

This pack bundles **no `tool_environment`** — it runs the system binaries
directly, so they must already be installed on the Simaptic server (installed
once by the operator, and part of `simaptic setup`):

- `nmap`
- `proxychains4` (proxychains-ng)

```bash
sudo apt-get install -y nmap proxychains4
```

If either binary is missing, `execute` **fails fast before launching** with a
message naming the missing binary and this install hint, rather than a raw
`FileNotFoundError` or an opaque proxychains error.

## What it does

`execute` builds an nmap command and runs it through the beacon's SOCKS proxy
via proxychains. Because proxychains can only carry TCP connections, every
scan is forced to **TCP-connect with no host discovery** (`nmap -sT -Pn`);
UDP, SYN, OS detection and ICMP ping are not available over the proxy.

Running a scanner on the server is an **admin-only** action: the plugin sets
`privileged_execution`, so both execute and stop require an admin user.

### Options

| Option | Meaning |
| --- | --- |
| `Beacon` | Beacon whose SOCKS proxy the scan routes through (name or session ID). |
| `Targets` | Whitespace-separated target IPs/CIDRs. |
| `ScanProfile` | `quick`, `top-ports` (default), `full`, or `service`. |
| `Ports` | Optional nmap `-p` port spec, overriding the profile. |
| `ExtraArgs` | Extra nmap flags, shell-tokenised. See the caveats below. |
| `ProxyDNS` | Resolve target names through the proxy (off by default). |

### Caveats

- **Use IP targets** unless the beacon does DNS over SOCKS. With `ProxyDNS`
  off, names resolve on the server, not in the target network. Turn
  `ProxyDNS` on only with a beacon that proxies DNS.
- **Dead-proxy guard.** nmap exits `0` even when every connection through a
  dead proxy failed (reporting an all-"filtered" result that looks clean). A
  `result_check` passed to the runner detects proxychains failing to reach the
  beacon's SOCKS bridge and fails the task instead of reporting a meaningless
  success.
- **TCP-connect is enforced.** `-sT -Pn` is always applied, and `ExtraArgs`
  that would send traffic the proxy cannot carry — raw-packet scan types
  (`-sS`, `-sU`, …), OS detection (`-O`, `-A`), host-discovery probes
  (`-PS`/`-PE`/…) — are **rejected**, because proxychains only intercepts
  libc `connect()`; such probes would egress the server's real NIC and leak
  outside the proxy without ever reaching the target.
- **ExtraArgs runs with the server's privileges.** It is tokenised without a
  shell (no shell injection), but nmap's own flags still act locally: output
  flags (`-oN`/`-oX`/…) write files, `--script` runs NSE, and `-iL` reads a
  file as the target list — all as the Simaptic server process. This is why the
  plugin is admin-only. Treat `ExtraArgs` as server-side command input.

## Development

```bash
SIMAPTIC_CE=/path/to/simaptic-ce scripts/test.sh --runslow
```

`SIMAPTIC_CE` points at a simaptic-ce core checkout (branch `main`); the pack's tests
import it and reuse its fixtures. Verified against Simaptic CE core providing the
server tool runner (`toolrunnerv2`, `BasePlugin.run_tool`, `result_check`).
