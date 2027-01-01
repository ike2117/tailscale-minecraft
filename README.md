<img src="assets/icon.svg" width="64" height="64" alt="">

# Tailscale Minecraft

A cross-platform **userspace Tailscale (`tsnet`) wrapper** for Minecraft servers and proxies, designed for **outbound TCP connections to private tailnet services**, with **opt-in inbound TCP and UDP** for services such as Geyser (Bedrock) and voice chat, without requiring root privileges, kernel modules, or `/dev/net/tun`.

> **Outbound-Only by Default:** Unless you enable an `[InboundTCP]` or `[InboundUDP]` section (the ones in the generated config are set to `Enabled = false`), this plugin/mod and its Go `tsbridge` helper open **no** listeners on the tailnet. Outbound `[TCPForward]` sections bind only to numeric loopback addresses (`127.0.0.0/8` or `[::1]`). There is no Tailscale Serve, Funnel, SOCKS5, or HTTP proxy.
>
> **Opt-In [Inbound TCP and UDP](#inbound-tcp-and-udp-geyser-and-voice-chat):** Each enabled `[InboundTCP]` or `[InboundUDP]` section opens one port on the node's Tailscale addresses, never on a host interface, and relays it to a numeric loopback address. TCP and UDP port spaces are independent (for example, port `19132` may be used in both `[InboundTCP]` and `[InboundUDP]`).
>
> **Tailnet-Layer ACL Reminder:** Even without inbound listeners, the embedded node is still a peer on your tailnet (and Tailscale handles NAT traversal/DERP). Enforce **Tailnet ACLs/grants and tags** (for example, assigning a `tag:mc-client` auth key with outbound-only grants) to restrict inbound tailnet-level access to this node.
>
> **Not Supported in v0.1:** Outbound UDP. Sections such as `[UDPForward]` or `[TCPServerTunnel]` are explicitly rejected with a clear message rather than silently ignored.

## Architecture

Instead of invoking a system `tailscaled` daemon or requiring `/dev/net/tun`, **Tailscale Minecraft** supervises a small embedded Go [`tsnet`](https://pkg.go.dev/tailscale.com/tsnet) helper binary (`tsbridge/`):

- **Zero privileged operations:** Never invokes `tailscaled`, `ip`, `iptables`, or `/dev/net/tun`. Works inside Pterodactyl, Docker, Kubernetes, and shared Minecraft hosts.
- **Single universal polyglot JAR:** `build/libs/tailscale-minecraft-0.1.2-universal.jar` targets **Java 17 bytecode** (`options.release = 17`, compatible with Java 17/21/25 and MC **1.17–1.21+**) with zero NMS and zero runtime library dependencies.
- **Dedicated `tsnet` helper (`tsbridge/`):** Reads a validated private (`0600`) JSON runtime config snapshot, persists Tailscale node state in a confined private (`0700` dir, `0600` state files) directory inside `<configDir>`, listens only on validated numeric loopback (`127.0.0.0/8` or `[::1]`) addresses on the host, and dials tailnet targets through `tsnet`'s userspace network stack. It listens on the tailnet only for enabled `[InboundTCP]` and `[InboundUDP]` ports. `tsnet.Server.Dial` would fall back to the host network for targets no tailnet peer routes (such as an unknown MagicDNS name), so `tsbridge` instead resolves and classifies each target first and refuses such targets without opening any connection.
- **SHA-256 binary extraction & symlink hygiene:** Detects `linux-amd64`, `linux-arm64`, and `windows-amd64`, rejects symbolic links for `tailscale.conf`, `.tsbridge-runtime.json`, the confined state directory (and intermediate path components), everything `tsnet` keeps in it (`tailscaled.state` and, in helpers built with diagnostic logs, `tailscaled.log.conf`, `tailscaled.log1.txt`, `tailscaled.log2.txt`, ...; hard links are rejected too), `<configDir>/bin`, the extracted binary, and the `.sha256` sidecar, verifies SHA-256 before extraction and before every watchdog restart, and applies POSIX executable permissions.
- **Immutable `0600` runtime config snapshot & clean child env:** Every validated session writes a private (`0600` POSIX) `.tsbridge-runtime.json` snapshot canonically from the validated model, strips `TS_*`, `TSNET_*`, `TAILSCALE_*`, and `SSLKEYLOGFILE` from the child process environment (so `tsnet` cannot consume unvalidated settings such as `TS_CONTROL_URL` or `TSNET_FORCE_LOGIN`; only `TS_NO_LOGS_NO_SUPPORT` is passed through), and re-verifies snapshot SHA-256, state dir confinement, and binary integrity before every watchdog restart.
- **Daemon watchdog, log redaction & confirmed teardown:** Pipes stdout and stderr asynchronously on daemon threads prefixed with `[Tailscale]`, redacts exact configured auth keys, `tskey-...` tokens, sensitive key assignments, and URL paths (so interactive login URLs never reach the server log), restarts unexpected exits with exponential backoff (`3s`, `6s`, `15s`, resetting after 60s of stable uptime), and stops the helper by closing its stdin → 7s grace (`tsnet` allows itself 5s of cleanup) → `destroy()` → 2s grace → `destroyForcibly()`, confirming child exit (refusing to report `STOPPED` or spawn overlapping children if termination fails). Because the helper exits when its stdin pipe closes, a killed or crashed JVM does not leave it running either.
- **Threading & Folia compatibility:** Subprocess I/O, binary extraction, watchdog restarts, and lifecycle commands execute off Minecraft's main/region threads. Player replies dispatch onto Folia's entity scheduler or Bukkit's main scheduler on Paper/Folia/Bukkit, onto the server executor on Fabric/Forge/NeoForge Brigadier, and via Adventure `Component` on Velocity.

## Supported Platforms & Versions

| Platform | Drop-in Folder | Target Versions | Config Location |
| --- | --- | --- | --- |
| Fabric / Quilt | `mods/` | MC 1.18–1.21+ (Java 17+) | `config/tailscale-minecraft/tailscale.conf` |
| Forge | `mods/` | MC 1.18.2–1.21+ (Java 17+) | `config/tailscale-minecraft/tailscale.conf` |
| NeoForge | `mods/` | MC 1.20.2–1.21+ (Java 17+) | `config/tailscale-minecraft/tailscale.conf` |
| Bukkit / Spigot / Paper / Purpur / Folia | `plugins/` | MC 1.17–1.21+ (Java 17+) | `plugins/TailscaleMinecraft/tailscale.conf` |
| Velocity | `plugins/` | Velocity 3.1.0+ (Java 17+) | `plugins/tailscale_minecraft/tailscale.conf` |

Platform descriptors coexisting in the universal JAR:
- `fabric.mod.json` (`environment: "server"`, `fabricloader >= 0.14.0`, `java >= 17`)
- `META-INF/mods.toml` (`loaderVersion = [1,)`, `displayTest = IGNORE_ALL_VERSION`)
- `META-INF/neoforge.mods.toml` (`loaderVersion = [1,)`)
- `plugin.yml` (`api-version: '1.17'`, `folia-supported: true`)
- `velocity-plugin.json` (`id: "tailscale_minecraft"`)

On Forge and NeoForge, physical-side detection fails closed: the mod stays disabled if `FMLEnvironment` does not explicitly confirm `DEDICATED_SERVER` or if lifecycle hooks cannot be registered.

## Quick Start

1. **Install the JAR:** Drop `tailscale-minecraft-0.1.2-universal.jar` into your platform's folder from the table above (`mods/` or `plugins/`). Note: locally built JARs only embed `tsbridge` when built with `-PbundleHelper=true`; otherwise set `TAILSCALE_BIN` to your standalone `tsbridge` binary.
2. **Generate the config:** Start the server once. It will start normally, log a "not configured" warning, and create `tailscale.conf` at the platform config path above.
3. **Create a Tailscale auth key:**
   - Open the Tailscale admin console → **Settings** → **Keys** → **Generate auth key**.
   - *(Recommended)* Under **Tags**, assign a tag such as `tag:mc-server` (define it in **Access Controls** first, e.g. `"tagOwners": { "tag:mc-server": ["autogroup:admin"] }`). Tagged nodes have key expiry disabled by default.
   - Leave **Reusable** off for a single persistent server (state is saved in `tailscaled.state` after first login). Leave **Ephemeral** off unless the server is temporary/disposable.
   - Copy the generated `tskey-auth-...` key (it is only shown once).
   - *(Headscale users: generate a pre-auth key on your Headscale server and set `ControlURL = https://headscale.example.com`.)*
4. **Configure credentials:** Put the key in `AuthKey` in `tailscale.conf` (and `chmod 600 tailscale.conf` on Linux/macOS), or pass it via the `TS_AUTHKEY` environment variable (preferred for Docker/Pterodactyl).
5. **Choose what to enable:** By default all inbound blocks are `Enabled = false`. Flip `Enabled = true` only on the sections you need (see the [Use-Case Matrix](#use-case-toggle-matrix) below) and add any outbound `[TCPForward]` blocks.
6. **Lock down tailnet access:** In Tailscale **Access Controls**, add narrow `grants` matching your enabled ports and remove or narrow any broad allow-all rules (see [Access and Limits](#access-and-limits)).
7. **Connect and verify:** Run `/tailscale reload` (or restart the server if you set `TS_AUTHKEY`). Run `/tailscale status` to confirm `tsbridge` is running, then test connecting from a permitted tailnet device (and confirm an unauthorized device is blocked).

## Configuration (`tailscale.conf`)

On first boot, an outbound-only default `tailscale.conf` is generated in the platform config directory. It includes inbound sections for Java Edition (`25565/tcp`), Geyser (`19132/tcp` and `19132/udp`), and Simple Voice Chat (`24454/udp`), all disabled with `Enabled = false`. If a placeholder `AuthKey`, missing auth key without persisted `tailscaled.state`, disallowed section, or non-loopback `BindAddress` or `[InboundTCP]` / `[InboundUDP]` `Target` is detected, the wrapper logs a clear warning and **halts startup gracefully without crashing the server**.

Allowed sections: `[Tailscale]` (exactly one), `[TCPForward]` (repeatable), `[InboundTCP]` (repeatable, opt-in), and `[InboundUDP]` (repeatable, opt-in).
- `[Tailscale]` accepts:
  - `AuthKey` — Ephemeral, reusable, or tagged Tailscale auth key (`tskey-auth-...`). Optional once valid persisted `tailscaled.state` exists in `StateDir`.
  - `Hostname` — Single DNS label for the tailnet node (optional; default `tailscale-minecraft`).
  - `ControlURL` — Optional custom coordination server URL for Headscale (must use `https://`, no userinfo/query/fragment).
  - `Ephemeral` — `true` or `false` (optional; default `false`).
  - `StateDir` — Relative path strictly confined inside `<configDir>` (optional; default `state`; created `0700` on POSIX, state files `0600`).
- `[TCPForward]` accepts:
  - `BindAddress` — Required numeric loopback `IPv4:port` (`127.0.0.0/8`) or `[::1]:port` (`1–65535`). Must be unique across forwards.
  - `Target` — Required non-loopback, non-unspecified tailnet `IPv4:port`, `[IPv6]:port`, or MagicDNS `hostname:port` (`1–65535`).
- `[InboundTCP]` accepts:
  - `Enabled` — `true` or `false` (optional; default `true`). `false` opens no listener, but the section's other options are still validated.
  - `ListenPort` — Required TCP port (`1–65535`, no leading zeros) to open on the node's Tailscale addresses. Must be unique across enabled `[InboundTCP]` sections (may match an `[InboundUDP]` port).
  - `Target` — Required numeric loopback `IPv4:port` (`127.0.0.0/8`) or `[::1]:port` (`1–65535`). Hostnames (including `localhost`), wildcard, LAN, and public addresses are rejected.
- `[InboundUDP]` accepts:
  - `Enabled` — `true` or `false` (optional; default `true`). `false` opens no listener, but the section's other options are still validated.
  - `ListenPort` — Required UDP port (`1–65535`, no leading zeros) to open on the node's Tailscale addresses. Must be unique across enabled `[InboundUDP]` sections (may match an `[InboundTCP]` port).
  - `Target` — Required numeric loopback `IPv4:port` (`127.0.0.0/8`) or `[::1]:port` (`1–65535`). Hostnames (including `localhost`), wildcard, LAN, and public addresses are rejected.

```ini
[Tailscale]
AuthKey = REPLACE_WITH_YOUR_AUTH_KEY
Hostname = mc-proxy-01
# ControlURL = https://headscale.example.com
# Ephemeral = false
# StateDir = state

# Outbound TCP forward: numeric loopback bind only -> tailnet IP:port or MagicDNS hostname:port
[TCPForward]
BindAddress = 127.0.0.1:25566
Target = 100.64.0.10:25565

# Repeat [TCPForward] for additional private tailnet services (e.g. database or backend servers)
# [TCPForward]
# BindAddress = 127.0.0.1:5432
# Target = postgres-primary.tail1234.ts.net:5432
```

### Use-Case Toggle Matrix

All default inbound sections ship with `Enabled = false`. Enable only what matches your setup, and add the corresponding `ip` entries to your Tailscale `grants` (replacing/narrowing default allow-all rules):

| Use case | Config changes in `tailscale.conf` | Tailscale `grants` `ip` (inbound) | Extra notes |
| --- | --- | --- | --- |
| **Outbound-only** (server/proxy → private DB, Redis, API, backend) | Leave all `[InboundTCP]` / `[InboundUDP]` at `Enabled = false`; add `[TCPForward]` (`BindAddress` → `Target`) | None needed to this node | Grant this node outbound access only to the target service/port |
| **Java Edition players** over Tailscale | Set `Enabled = true` on `[InboundTCP]` `25565` → `127.0.0.1:25565` | `"tcp:25565"` | Players connect to the server's Tailscale IP or MagicDNS name |
| **Bedrock / Geyser (NetherNet, built-in signaling)** | Set `Enabled = true` on `[InboundTCP]` `19132` **and** `[InboundUDP]` `19132` | `"tcp:19132", "udp:19132"` | Check `transport`, leave `bedrock.address` at `0.0.0.0` (firewall externally), see [Geyser (Bedrock)](#geyser-bedrock) |
| **Bedrock / Geyser (`transport: both`)** | `[InboundTCP]` `19132` + `[InboundUDP]` `19132` (RakNet) + second `[InboundUDP]` for `webrtc-port` (e.g. `19133`) | `"tcp:19132", "udp:19132", "udp:19133"` | Include `:19133` in advertised address if needed |
| **Bedrock / Geyser (RakNet only / external `nxs` signaling)** | Set `Enabled = true` on `[InboundUDP]` `19132`; leave `[InboundTCP]` `19132` at `Enabled = false` | `"udp:19132"` | Clients drop RakNet starting in Bedrock 26.60 |
| **Simple Voice Chat (standalone server)** | Set `Enabled = true` on `[InboundUDP]` `24454` → `127.0.0.1:24454` | `"udp:24454"` | Set `voice_host` if Java players don't also join over Tailscale |
| **Simple Voice Chat (Velocity/proxy plugin)** | Change the voice chat `[InboundUDP]` to `ListenPort = 25577`, `Target = 127.0.0.1:25577` and `Enabled = true` | `"udp:25577"` | Run this plugin on the proxy; set `voice_host` in `voicechat-proxy.properties` |

### Inbound TCP and UDP (Geyser and Voice Chat)

The generated `tailscale.conf` already contains these sections, all with `Enabled = false`, so nothing is open to the tailnet by default:

| Service | Section(s) | Port |
| --- | --- | --- |
| Java Edition | `[InboundTCP]` | `25565/tcp` |
| Geyser (Bedrock) | `[InboundTCP]` and `[InboundUDP]` | `19132/tcp` and `19132/udp` |
| Simple Voice Chat (standalone server) | `[InboundUDP]` | `24454/udp` |

Set `Enabled = true` on each service that tailnet peers should reach, and add further sections for others. In a `tailscale.conf` generated by an earlier version, add the sections yourself; a section without `Enabled` is enabled. For example, with Geyser and voice chat enabled and Java Edition left disabled:

```ini
# Java Edition
[InboundTCP]
Enabled = false
ListenPort = 25565
Target = 127.0.0.1:25565

# Geyser (Bedrock with NetherNet built-in signaling needs BOTH TCP and UDP on the Geyser port; see below)
[InboundTCP]
Enabled = true
ListenPort = 19132
Target = 127.0.0.1:19132

[InboundUDP]
Enabled = true
ListenPort = 19132
Target = 127.0.0.1:19132

# Simple Voice Chat on a standalone server (UDP only)
[InboundUDP]
Enabled = true
ListenPort = 24454
Target = 127.0.0.1:24454
```

After `/tailscale reload`, the log shows `1 inbound TCP port(s) open to the tailnet; 2 inbound UDP port(s) open to the tailnet`. Disabled sections are not counted.

Enable the Java Edition section to let tailnet-only players reach a local Minecraft server or proxy on port `25565`. `[InboundTCP]` also works for other loopback TCP services. Either way, keep the [access, source IP, and limit caveats](#access-and-limits) below in mind.

#### Geyser (Bedrock)

Minecraft: Bedrock Edition is replacing the UDP-only RakNet transport with **NetherNet**. According to Geyser's [announcement](https://geysermc.org/blog/preparing-for-nethernet) of October 2026, NetherNet has been rolling out since client version 26.40, and clients stop connecting over RakNet with 26.60. Geyser still defaulted to RakNet at that time, so check that `transport` in the `bedrock` section of its config is `nethernet` or `both`. RakNet alone needs only `[InboundUDP]`.

With Geyser's built-in signaling, a NetherNet connection has two phases:

1. **Signaling (TCP):** HTTP (or HTTPS, if configured) on the Bedrock port, `19132` by default.
2. **Gameplay (UDP / WebRTC):** Also port `19132` by default if Geyser runs only NetherNet. If it runs both transports, RakNet keeps the Bedrock port and NetherNet needs a different `webrtc-port`, such as `19133`.

**What `tailscale-minecraft` handles:** Forwarding the configured `[InboundTCP]` signaling port(s) and `[InboundUDP]` gameplay port(s) from the node's Tailscale IP(s) to numeric loopback (`127.0.0.1` or `[::1]`).

**What you still must configure and verify in Geyser / host / Tailscale** (note: end-to-end Bedrock + Geyser NetherNet over Tailscale has **not been live-tested** in this project's CI):

- **Do not bind Geyser to `127.0.0.1`:** Per Geyser's [NetherNet documentation](https://geysermc.org/wiki/geyser/nethernet-https/), NetherNet does **not** work if Geyser listens only on `127.0.0.1`. Leave `address` in the `bedrock` section at `0.0.0.0`, which still accepts loopback connections from `tsbridge`. Geyser is then also reachable on the host's own interfaces, so block its TCP and UDP ports there with the **host firewall** (but not on loopback) if you want the server reachable only over Tailscale.
- **Advertised addresses:** `tsbridge` runs in userspace, so no host interface has the node's Tailscale IP, and Geyser cannot discover it. If signaling succeeds but gameplay fails to connect, tell Geyser's built-in signaling which address to send to players: set `advertise-addresses` in the `builtin` part of the `signaling` section, or the JVM property `-DgeyserAdvertiseAddresses=<tailscale-ip>`, which [overrides it](https://geysermc.org/wiki/geyser/geyser-command-line-arguments-and-system-properties). The property takes a comma-separated list, so also include the public address if players outside the tailnet join. An address without a port uses the WebRTC port; append the `[InboundUDP]` `ListenPort` if it differs (for example, `100.64.0.5:19133`). The property does not apply to external signaling, which has its own `advertise-addresses` in the `nxs` section. Whether forwarding one TCP and one UDP port with an advertised Tailscale IP is sufficient for all Bedrock clients and Geyser builds has **not been live-verified** here.
- **Both transports or separate ports:** With `transport: both`, add `[InboundTCP]` for the signaling port, `[InboundUDP]` for `webrtc-port`, and a second `[InboundUDP]` for the RakNet port. Adjust the ports likewise if you changed Geyser's signaling port. With external signaling only (`mode: nxs`), Geyser needs no TCP port, so leave its `[InboundTCP]` section at `Enabled = false`.
- **Plain HTTP "Trust on First Use" prompt:** Geyser's built-in signaling defaults to plain HTTP, so Bedrock clients ask players whether to trust the server the first time they join, unless you configure HTTPS signaling with a domain and TLS certificate (see Geyser's [NetherNet HTTPS guide](https://geysermc.org/wiki/geyser/nethernet-https/)).
- **Tailnet ACLs / grants:** Allow **both** TCP and UDP for the Geyser port(s) in your tailnet policy (for example, `"ip": ["tcp:19132", "udp:19132"]`).

#### Simple Voice Chat

Clients normally use the address they joined the server with. Unless Java Edition players are also joining over Tailscale via `[InboundTCP]` on the same node, `voice_host` must name the node's Tailscale IP or MagicDNS name and the `ListenPort` (note that `voice_host` applies to every player, so anyone outside the tailnet loses voice chat). Where to set it depends on the deployment:

- **Standalone server:** Set `voice_host` in the server's `voicechat-server.properties`, such as `100.64.0.5:24454`.
- **Behind a proxy with the voice chat proxy plugin:** Run this plugin on the proxy and forward the *proxy's* voice chat port. By default that is the same number as the proxy's Minecraft port, `25577` for Velocity according to the voice chat documentation (check `bind` in `velocity.toml`), so use `ListenPort = 25577` and `Target = 127.0.0.1:25577` instead of `24454`. Set `voice_host` in the proxy's `plugins/voicechat/voicechat-proxy.properties`, such as `100.64.0.5:25577`; the backend servers' `voice_host` is ignored. The proxy reaches the backends' voice ports itself, so do not add those here. See the [official proxy setup guide](https://modrepo.de/minecraft/voicechat/wiki/proxy_setup).

In both cases, voice chat must listen on the loopback address in `Target`, which it does unless `bind_address` (or, if that is empty, the server's or proxy's own bind address) names another one.

#### Access and Limits

**Who can connect:** Every peer that your tailnet policy allows to reach the node on those TCP/UDP ports. The default Tailscale policy allows all peers, and `tsbridge` adds no authentication of its own, so restrict access with ACLs or grants. For example, with the node tagged `tag:mc-server` and players in `group:players` (Geyser NetherNet on `19132` TCP+UDP and Simple Voice Chat on `24454` UDP):

```json
{
  "grants": [
    { "src": ["group:players"], "dst": ["tag:mc-server"], "ip": ["tcp:19132", "udp:19132", "udp:24454"] }
  ]
}
```

**Adding this grant alone restricts nothing.** Grants and ACLs are additive: access is allowed if *any* rule allows it, and there are no deny rules. Remove or narrow every other rule that covers the node, above all the default allow-all rule (`"src": ["*"], "dst": ["*"], "ip": ["*"]` in `grants`, or `"action": "accept", "src": ["*"], "dst": ["*:*"]` in `acls`). Before removing it, add rules for any other access your tailnet relies on. Then test from two devices: a permitted one must reach the service, and an unauthorized one must not.

The loopback-only `Target` keeps peers from reaching other machines on the host's LAN through `tsbridge`. They can still reach whatever listens on that loopback port, so expose only services meant for them. In particular, do not use the `BindAddress` of a `[TCPForward]` as a `Target`: peers would then reach that forward's target with this node's tailnet identity instead of their own.

**Source IP caveat:** `tsbridge` relays connections and datagrams from the host itself, so the target sees a local loopback address (`127.0.0.1` or `::1`, matching the address family of `Target`) with a distinct ephemeral port per active connection/session, never the player's Tailscale IP. IP bans and per-IP rate or connection limits therefore treat all tailnet players as one: banning that loopback address locks out everyone. Ban by account instead, or remove the peer's access in your tailnet policy.

**Limits:**
- **Inbound TCP (`[InboundTCP]`):** At most 512 active connections across all `[InboundTCP]` sections, and at most 32 active connections per remote source IP, with a 5-second local dial timeout. Excess connections are closed immediately with a rate-limited warning (never logging remote peer addresses). If a peer vanishes without closing its connection, such as a phone that lost its network, an idle connection with no unacknowledged sent data normally expires after about 6.5 minutes of unanswered TCP keepalives; otherwise, TCP retransmission timeouts determine when it is released.
- **Reserved TCP port:** Tailscale's PeerAPI uses one TCP port on the node's Tailscale addresses, normally between `32768` and `65535`. If an `[InboundTCP]` `ListenPort` matches it, `tsbridge` refuses to start and logs the conflicting port; choose another one. `[InboundUDP]` ports are unaffected.
- **Inbound UDP (`[InboundUDP]`):** A session is one source IP and port of a peer on one `[InboundUDP]` port. At most 512 can be active at a time across all `[InboundUDP]` sections, and at most 32 of them from the same source IP, so one peer cannot use up the capacity by itself. Datagrams that would need further sessions are dropped with a rate-limited warning. A session is released after 2 minutes without a datagram from the player. Replies are likewise dropped with a warning if the tailnet connection cannot keep up.
- If the node's Tailscale IP changes while it is running, run `/tailscale restart` to listen on the new one.

### Environment Variable Overrides (Docker / Pterodactyl)

Any of the following environment variables override the corresponding values in `tailscale.conf`. All `TS_*` variables except `TS_NO_LOGS_NO_SUPPORT` are stripped from `tsbridge`'s child environment before launch so `tsnet` strictly follows the validated `.tsbridge-runtime.json` snapshot.

| Environment Variable | Target Section / Option |
| --- | --- |
| `TS_AUTHKEY` | `[Tailscale]` `AuthKey` |
| `TS_HOSTNAME` | `[Tailscale]` `Hostname` |
| `TS_CONTROL_URL` | `[Tailscale]` `ControlURL` |
| `TS_EPHEMERAL` | `[Tailscale]` `Ephemeral` (`true`/`false`) |
| `TS_STATE_DIR` | `[Tailscale]` `StateDir` (relative path confined inside `<configDir>`) |
| `TS_BIND_ADDRESS` | First `[TCPForward]` `BindAddress` (numeric loopback `127.0.0.0/8` or `[::1]`) |
| `TS_TARGET` | First `[TCPForward]` `Target` (tailnet `IP:port` or MagicDNS `hostname:port`) |
| `TS_NO_LOGS_NO_SUPPORT` | Not a config option; passed to `tsbridge`; `true` disables uploads by helpers built [with diagnostic logs](#security-note). The bundled helpers never upload, so leave it unset: `tsnet` disconnects a node that sets it if the tailnet requires logging |
| `TAILSCALE_BIN` | Optional path to a pre-installed executable `tsbridge` binary (must be a regular non-symlink executable file; see [trust boundary](#filesystem-trust-boundary)) |

`[InboundTCP]` and `[InboundUDP]` have no environment variables, so inbound ports are only ever opened by the config file.

### Unattended Authentication Recovery

The bundled `tsbridge` never logs interactive login URLs, because whoever opens one can claim the node. (Helpers you build yourself need [`-tags=ts_omit_logtail`](#security-note) for this.) If the log says `Tailscale login required`, the auth key is missing, invalid, or expired, or the saved node's key has expired. The helper then exits after 90 seconds and is restarted with backoff until you fix it:

1. Create a new auth key in the Tailscale admin console (or on your Headscale server).
2. Run `/tailscale stop`.
3. Set the new key in `AuthKey` or `TS_AUTHKEY`. If the saved node expired, also move `tailscaled.state` out of `StateDir`: `tsnet` can ignore a new key while it has saved state. The server then joins as a new node, so its Tailscale IP may change; remove the old node and check any ACLs that name it.
4. Run `/tailscale start`. A changed `TS_AUTHKEY` requires restarting the Minecraft server instead.

To avoid expiry, use a [tagged](https://tailscale.com/kb/1068/tags) auth key (key expiry is disabled for tagged nodes by default) or disable key expiry for the node in the admin console.

## Admin & Console Commands

Available to **server console** and **OPs** (`tailscale.admin` on Bukkit/Spigot/Paper/Purpur/Folia, granted to OPs by default unless explicitly denied, and Velocity; OP level `>= 2` or MC 1.21.11+ `COMMANDS_GAMEMASTER` via reflective Brigadier on Fabric with Fabric API, Forge, and NeoForge). Existing `/tailscale` or `/ts` commands owned by other mods/plugins are skipped rather than overwritten/merged (best-effort on Velocity), and authorization is rechecked inside every execution callback.

- `/tailscale status` (alias `/ts status`) — live state (`RUNNING` explicitly notes that the `tsbridge` process is running and tailnet connectivity is not independently verified), PID, uptime, restart count, binary/config path, and last exit code/detail (never prints auth keys).
- `/tailscale start` — start `tsbridge` if stopped/unconfigured.
- `/tailscale stop` — cleanly stop `tsbridge` without triggering watchdog auto-restart.
- `/tailscale restart` — cleanly stop and restart `tsbridge`.
- `/tailscale reload` — re-read `tailscale.conf` + environment overrides, re-validate all rules, and restart or halt gracefully.

## Project Structure

```text
tailscale-minecraft/
├── tsbridge/    # Go tsnet helper (outbound TCP, opt-in inbound TCP/UDP) & Go unit tests
├── core/        # Binary extraction, strict config/env manager, subprocess watchdog, shared command handler
├── fabric/      # Fabric & Quilt DedicatedServerModInitializer adapter
├── forge/       # Forge @Mod reflection-safe adapter (MC 1.18.2–1.21+)
├── neoforge/    # NeoForge @Mod reflection-safe adapter (MC 1.20.2–1.21+)
├── bukkit/      # Unified Bukkit/Spigot/Paper/Purpur/Folia JavaPlugin adapter
└── velocity/    # Velocity 3.1.0+ proxy adapter (velocity-plugin.json)
```

## Build & Release Packaging

### Fast Offline Build & Test (Default)
```bash
./gradlew build
```
Produces `build/libs/tailscale-minecraft-0.1.2-universal.jar` without compiling or bundling the Go `tsbridge` binaries (ideal for fast local Java dev/CI, or deployments using `TAILSCALE_BIN`).

### Building the Go Helper (`tsbridge`) Standalone
Requires the Go version in `tsbridge/go.mod` (Go 1.21+ downloads it automatically). Keep that version and `tailscale.com` current, since `tsbridge` embeds the Go standard library and the Tailscale client and receives their security fixes only by being rebuilt. CI runs `govulncheck` against both on every change and weekly.
```bash
cd tsbridge
go vet -tags=ts_omit_logtail ./...
go test -race -tags=ts_omit_logtail ./...
CGO_ENABLED=0 go build -tags=ts_omit_logtail -trimpath -ldflags "-s -w" -o tsbridge .
```
Always pass `-tags=ts_omit_logtail`: without it, interactive login URLs end up in `tsnet`'s diagnostic logs (see [Security Note](#security-note)). `go version -m tsbridge` shows the tags of an existing binary.

Point `TAILSCALE_BIN` at the resulting real (non-symlink) executable path, or bundle all platforms into the universal JAR below.

### Release Build with Bundled `tsbridge` Binaries
Because `tsnet` Go binaries are roughly 20–40 MB per platform uncompressed, bundling is opt-in:
```bash
# Cross-compile tsbridge for linux-amd64, linux-arm64, and windows-amd64 (requires Go, see above):
./gradlew build -PbundleHelper=true

# Or stage prebuilt binaries from <dir>/{linux-amd64/tsbridge,linux-arm64/tsbridge,windows-amd64/tsbridge.exe}
# (build these with -tags=ts_omit_logtail as above; the tag is not checked):
./gradlew build -PbundleHelper=true -PhelperBinariesDir=/path/to/prebuilt-bin
```
`:verifyUniversalJar` checks all five platform descriptors, zero stub/API leakage, Java 17 bytecode (`<= 61`), and (when `-PbundleHelper=true`) verifies every bundled `tsbridge` binary's SHA-256 against its packaged `.sha256` sidecar.

### Manual Smoke Test

CI covers Linux and Windows (`windows-latest`), but never joins a real tailnet or starts a real Minecraft server or proxy. Before a release, check the bundled JAR on each platform you support, with a test auth key and a tailnet TCP service as the `Target`:

1. First boot without a key: the server starts normally, `tailscale.conf` is generated, and a "not configured" warning is logged.
2. Set `AuthKey` and one `[TCPForward]`, then run `/tailscale reload`: the log shows `tsbridge ready (1 loopback TCP forward(s) active)`, and a client on the host reaches the service through `BindAddress`.
3. Set `Enabled = true` on an `[InboundTCP]` and/or `[InboundUDP]` section and reload: the log reports the open inbound TCP/UDP port counts, another tailnet device reaches the service, and the port is unreachable on the host's LAN address (unless the service itself listens there).
4. Remove `AuthKey` and restart the server: the node reconnects from its saved state.
5. Stop the server, then start it again and kill its JVM: no `tsbridge` process remains either time.
6. Search the server log: it contains no auth key or login URL.

## Security Note

Never commit Tailscale auth keys, live configs, or `tailscaled.state` files (`*.conf`, `*.key`, `*.state`, `.tsbridge-runtime.json`, and `state/` are gitignored).

Prefer `TS_AUTHKEY` or `chmod 600 tailscale.conf`; a warning is logged if the file contains an `AuthKey` and other users can read it.

The bundled `tsbridge` helpers are built with `-tags=ts_omit_logtail`, which removes `tsnet`'s diagnostic log: nothing is uploaded to Tailscale (`log.tailscale.com`) and no `tailscaled.log*` files are written. Tailscale may therefore be unable to provide support for the node, and it does not send network flow logs.

A helper built without that tag (for `TAILSCALE_BIN` or `-PhelperBinariesDir`) keeps this log in `StateDir` and uploads it, even with a custom `ControlURL`. `tsnet` writes messages there **before** `tsbridge` can redact them, including interactive login URLs. `TS_NO_LOGS_NO_SUPPORT=true` stops only the upload, not the files, so rebuild with the tag instead. If such a helper has run before, delete the leftover `tailscaled.log1.txt` and `tailscaled.log2.txt` from `StateDir` while the server is stopped.

### Local Access to Forwards

**Any local process that can connect to a configured `BindAddress` can use that forward with the embedded node's tailnet identity.** Loopback ports have no authentication: this includes every user on the host, other plugins, and other containers sharing the same network namespace (such as containers in one Kubernetes pod or with Docker's `--network host`). Tailnet ACLs see only the embedded node, not the process behind it. Forward only what the server needs, restrict the node with narrow ACLs/grants, and keep authentication enabled on the target services (for example, database passwords and Velocity's forwarding secret).

### Filesystem Trust Boundary

The wrapper trusts the OS user that runs the Minecraft server, and everything that user (including any other plugin or mod in the same JVM) can write. The checks below catch mistakes and links planted by *other* users, not a hostile process running as the same user:

- `tailscale.conf`, `.tsbridge-runtime.json`, `StateDir` (and every component beneath `<configDir>`), the files directly inside `StateDir`, `<configDir>/bin`, the extracted binary, and its `.sha256` sidecar must not be symbolic links (or, for `StateDir` and its components, Windows junctions). Config files are opened with no-follow semantics (`LinkOption.NOFOLLOW_LINKS` in Java, `O_NOFOLLOW` on POSIX and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows in `tsbridge`). Snapshots are written to a new `0600` file and atomically moved into place.
- `StateDir` is confined strictly inside `<configDir>` with `0700` owner-only POSIX permissions so state files inside (`0600`) are accessible only to the server user. It must not contain links, FIFOs, or other special files, and the files `tsnet` manages must be regular files. Files directly inside it must not have other hard links, so do not back it up with hard-link copies such as `cp -l`. Both the wrapper and `tsbridge` check this before every launch (on Windows, only `tsbridge` can check for hard links).
- `tsbridge` independently requires `StateDir` to lie strictly beneath the directory of its runtime snapshot and, on POSIX, the snapshot to be inaccessible to group and others. It therefore refuses to start on mounts that cannot represent `0600` (such as some CIFS or FAT mounts).
- `<configDir>/bin` has group and other write access removed. `<configDir>` itself is left as you configured it, so do not make it writable by other users.
- Snapshot SHA-256, state directory confinement, and binary integrity are verified right before each launch, though a same-user process could still race between verification and `exec`.
- `TAILSCALE_BIN` is trusted as configured and is **not** checksum-verified; the path itself must not be a symbolic link (pass the output of `readlink -f`).

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).

Licenses of the third-party components bundled in release JARs are in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). Regenerate it when a bundled dependency or the Go toolchain changes.
