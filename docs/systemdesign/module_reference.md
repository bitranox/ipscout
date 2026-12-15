# Module reference: ipscout

## Links and references

**Repository:** https://github.com/bitranox/ipscout
**PyPI:** https://pypi.org/project/ipscout/
**Documentation:** [README.md](../../README.md), [installation](../installation.md),
[usage](../usage.md), [development](../development.md), [CHANGELOG](../../CHANGELOG.md)

---

## Problem statement

Probing whether a host answers is the sort of thing that looks solved until you look at how it is
usually done. The common approach spawns the system `ping` binary and scrapes its output with
regular expressions. That has four consequences worth naming:

1. The output of `ping` is a message written for a human, so it changes with locale, distribution
   and version. A parser built on it fails silently on a machine configured differently.
2. One process per probe. A sweep of a thousand hosts is a thousand `fork`/`exec` pairs.
3. Raw sockets are the usual alternative, and they need root or `CAP_NET_RAW`.
4. Errors and network conditions collapse into one answer. A permission problem and a dead host
   read identically.

ipscout answers all four in-process. ICMP goes over an unprivileged socket on Linux and macOS and
through the IP Helper API on Windows, no subprocess is ever spawned, and the error contract keeps
setup problems separate from network conditions.

---

## Solution overview

1. **Unprivileged ICMP everywhere.** `SOCK_DGRAM`/`IPPROTO_ICMP` on Linux and macOS,
   `IcmpSendEcho` via `iphlpapi.dll` on Windows. A raw socket is tried only as a fallback, so
   running as root keeps working on a host where ping sockets are disabled.
2. **Transports behind a protocol.** The probing policy depends on the protocols in `ports.py` and
   never on a concrete backend.
3. **A strict error contract.** Setup problems raise a typed exception whose message names the fix.
   Network conditions come back as data.
4. **Frozen Pydantic results.** Every public callable returns a validated model, never a dict, and
   derived statistics are computed fields so a dump cannot drop them.
5. **One JSON boundary.** All CLI commands render through a single helper, so no command can
   support JSON on its success path and forget it elsewhere.
6. **Wire formats are pure functions.** Every parser - ICMP, netlink, BSD routing messages, ARP,
   neighbour discovery, TCP, BOOTP/DHCP, SNMP BER - is bytes in and a record out, with no socket in
   sight. That is what lets the macOS and Windows formats be tested adversarially from Linux, and
   the privileged ones be tested without privilege.
7. **Privilege is refused, never faked.** The operations that need elevation - the half-open SYN
   scan, active MAC resolution where the platform needs a raw or link-layer socket, a static
   neighbour write or removal, observing a DHCP handshake, and traceroute on macOS - raise with the
   requirement named. None of them degrades to a weaker measurement under the same name.

---

## Architecture

### Layer structure

The import-linter contract `Layered dependencies point one way only` is enforced in CI. Layers are
listed highest first; each may import only from those below it.

```
scan : subnet : portscan : banner : snmp : mtu : wol : dhcp   sweeps and single-purpose probes
api          ping / aping / ping_many / aping_many / is_reachable / ais_reachable
traceroute   traceroute / atraceroute / trace_path / atrace_path
static_neighbours  set_neighbour / remove_neighbour
neighbours   neighbours / lookup_mac / get_mac_address / resolve_active
leases_linux the OS lease store
interfaces : routes
service      probe sequencing and aggregation
factory      picks the backend for this platform, family and options
transport_posix : transport_windows : transport_tcp
  : interfaces_posix : interfaces_windows
  : routes_linux : routes_macos : routes_windows
  : neighbours_linux : neighbours_macos : neighbours_windows
  : dhcp_linux : dhcp_windows : dhcp_macos
packet : deadline : resolve : ports : winapi : netlink : bsdroute : arp : tcpsyn
  : pool : sockerr : unixio : bootp : bpf : snmpber
models
errors
```

`cli.py`, `serialize.py`, `typed_click.py`, `__main__.py` and `__init__conf__.py` sit outside the
contract as the CLI adapter. The package `__init__.py` re-exports from every layer.

### Why the layers are split this way

**Transports sit behind a protocol, not behind a base class.** `ports.py` declares `EchoTransport`
and `AsyncEchoTransport` as `Protocol`s. `service.py` and `traceroute.py` are written against those
protocols and import no concrete backend, which is why their tests hand them a real in-process fake
rather than monkeypatching a module attribute. The substitution point is a constructor argument.

**Only the factory knows the platform on the probing path.** `factory.py` is the one module on the
ping and traceroute path that branches on `sys.platform`, so `api`, `service` and `traceroute` are
platform-free and runnable on any machine under test. The local-network dispatchers (`interfaces`,
`routes`, `neighbours`, `static_neighbours`, `subnet`, `mtu`, `portscan`, `dhcp`) each pick their
own per-OS backend the same way. Everything in the backend layer is a single platform's
implementation detail.

**The service owns policy, the transport owns transit.** How many echoes, how far apart, what counts
as reached is `service.py`. How one echo travels is a transport. Splitting them is what lets a probe
be paced identically across ICMP, TCP, POSIX and Windows.

**The API layer owns the error contract**, because it is the only layer that knows both what the
caller asked for and what the machine could do. A transport reports what happened, including
"nothing came back", and raises only when it cannot probe at all.

### Data flow, one ping

1. `api.ping` resolves the target once through `resolve.resolve_one`, which fixes the address
   family up front rather than guessing it later. The async entry points (`aping`,
   `ais_reachable`, `atraceroute`, `agrab_banners`, `aread_snmp_system`, `ascan_ports`, and the
   hop names of `atrace_path`) run that lookup in a worker thread, because `getaddrinfo` blocks for as long as the name server takes and one slow name on
   the loop thread would stall every other probe in a sweep.
2. `api._request` builds a `service.PingRequest`. Pydantic field bounds reject a bad `times`,
   `timeout` or `interval` here, before any packet moves, identically for every caller path.
3. `factory.make_transport` picks the backend.
4. `service.run_ping` sends the echoes, paced against the run's start so a slow reply does not push
   every later echo later, and folds the outcomes into a `ResponseObject`.
5. On the CLI path, `cli._emit` renders it as text or as JSON through `serialize.dumps`.

---

## Token matching, and why the identifier is useless

An unprivileged datagram ICMP socket does not let the process choose its ICMP identifier. The kernel
overwrites that field with a value of its own derived from the socket, so the identifier that comes
back is not the one that was sent. Measured on Linux: an echo sent with identifier `0xBEEF` produced
a reply carrying `0x4C36`.

Matching replies on the identifier, which is what a textbook implementation does, would therefore
never match, and every healthy host would read as 100% loss. So every request embeds a random token
in its payload, behind an `IPSCOUT1` magic prefix, and a reply counts as ours only if the sequence
number and the payload token both come back intact.

That rule is independent of the kernel's rewriting, so the same matching logic is correct on
datagram sockets, on raw sockets, and on the Windows API backend. It also solves a second problem:
several processes on one host can hold ICMP sockets at once and may be handed copies of each other's
replies. A foreign reply fails the token check and is discarded rather than counted as an answer to
a probe nobody sent.

Two other wire-level facts are handled in `packet.py`:

- **A leading IP header may or may not be present.** Linux ping sockets deliver the ICMP message
  alone; macOS prepends the full IPv4 header, as BSD raw sockets do. Parsing the IP header as an
  ICMP header yields a type byte of `0x45`, which matches no ICMP type, so every reply would be
  discarded. The prefix is detected from the data, not from `sys.platform`: ICMPv4 type numbers are
  all below 16, so a first byte whose high nibble is 4 can only be an IPv4 version field.
- **IPv6 checksums are the kernel's job.** The ICMPv6 checksum covers a pseudo-header containing the
  source address, which user space does not reliably know, so the field is sent as zero.

---

## Measured platform matrix

Established by running the suite on real CI runners, not by reading documentation.

| Capability                 | Linux                              | macOS                         | Windows                           |
|----------------------------|------------------------------------|-------------------------------|-----------------------------------|
| ICMP echo, no elevation    | `SOCK_DGRAM`/`IPPROTO_ICMP`        | `SOCK_DGRAM`/`IPPROTO_ICMP`   | `IcmpSendEcho` via `iphlpapi.dll` |
| Traceroute                 | yes, `IP_RECVERR` + `MSG_ERRQUEUE` | only on a raw socket, so root | yes, `IP_TTL_EXPIRED_TRANSIT`     |
| Async model                | one socket on the event loop       | one socket on the event loop  | blocking C call in a thread pool  |
| Interface enumeration      | `getifaddrs`                       | `getifaddrs`                  | `GetAdaptersAddresses`            |
| Route lookup               | netlink `RTM_GETROUTE`             | routing socket `RTM_GET`      | `GetBestRoute2`                   |
| Observing a DHCP handshake | `AF_PACKET`, needs root            | `/dev/bpf`, needs root        | `SIO_RCVALL`, needs Administrator |

### Traceroute on macOS

Measured on a macOS runner: `MSG_ERRQUEUE` is not defined there, and a plain receive on an
unprivileged datagram ICMP socket returns nothing at all, so such a process never observes ICMP
Time Exceeded. Rather than returning a column of silent hops - which would look like a broken
network instead of a missing capability - `traceroute` refuses.

What it refuses on is the point. The capability is read from the transport's own
`supports_ttl_discovery`, which asks the socket in hand rather than `sys.platform`. Linux surfaces
expired hops on the error queue, on any socket. macOS surfaces them nowhere on a datagram socket
but delivers them as ordinary ICMP Time Exceeded packets on a **raw** one, which a privileged
process gets - so macOS traces perfectly well as root, through exactly the same code.

The distinction is the socket type, not the operating system. The TCP transport is refused
through the same predicate, having no hop limit to expire at all.

Every ICMP error is credited only to the probe it quotes: the error-queue entry hands back the
request as sent, and a Time Exceeded datagram carries it after the router's header. The quote
holds the sequence, and the token when it reaches that far; a router that quotes only the eight
header bytes RFC 792 requires leaves the sequence alone. A raw socket sees every ICMP message
for the host, so the quoted destination must also be the probe's own, and on a raw socket the
identifier too, which the kernel rewrites only on a ping socket. A Time Exceeded concerns only
a probe sent with a hop limit.

What an error means is read from its ICMP type. Time Exceeded names the hop. Destination
Unreachable, Packet Too Big, Parameter Problem and a local error mean the probe was not
delivered, so its wait ends without an answer. A Redirect or Source Quench says nothing of the
kind (a redirecting router still forwards the packet), so it is read and ignored.

Both transports drain the error queue before every send and on every readiness. An entry left
unread keeps the socket readable, which spins an event loop, and makes the kernel refuse the
next send with its errno; a send refused that way is retried once after the drain.

### The Linux socket-option fallback

CPython exposes `IP_RECVERR` and `IPV6_RECVERR` only from 3.14. On 3.10 through 3.13 the lookup
comes back empty, and the capability check would answer "traceroute unsupported" on Linux.
`transport_posix.socket_const` therefore falls back to the kernel ABI values on Linux (`IP_RECVERR`
11 from `linux/in.h`, `IPV6_RECVERR` 25 from `linux/in6.h`). Those are fixed forever, since
changing one would break every compiled binary on the platform.

Neither a 3.14 development machine nor CI, whose Linux runners refuse ICMP outright and skip those
tests, would show the gap without it.

### Windows timing resolution

`IcmpSendEcho` reports round-trip time in whole milliseconds, so anything faster than 1 ms reads as
zero. `transport_windows.py` measures with `time.perf_counter` around the call and uses the API's
own value only as a fallback, which keeps loopback and LAN timings meaningful.

Its timeout is coarse as well: the API expires a request on a timer of about 500 ms, so a call
started at a random moment gave up up to about 400 ms early and reported a reply that came in time
as lost. `api_timeout_ms` gives the call 500 ms more than the caller's timeout, and `echo_outcome`
counts a reply later than that timeout as no answer.

---

## Modules

### Public surface

| Module                 | Role                                                                                                                                                                                |
|------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `__init__.py`          | Re-exports the public API so importers depend on the package, not its layout.                                                                                                       |
| `api.py`               | `ping`, `aping`, `ping_many`, `aping_many`, `is_reachable`, `ais_reachable`. Owns the error contract.                                                                               |
| `traceroute.py`        | `traceroute`, `atraceroute`, `trace_path`, `atrace_path`, and the capability refusal.                                                                                               |
| `interfaces.py`        | `local_interfaces`, dispatching to the per-OS backend.                                                                                                                              |
| `routes.py`            | `query_route`, `default_gateway`, dispatching to the per-OS backend.                                                                                                                |
| `neighbours.py`        | `neighbours`, `lookup_mac`, `get_mac_address`, `resolve_active`, `normalise_mac`, and `ask_or_read_cache`, the one rule for falling back from an active ask to the cache.           |
| `static_neighbours.py` | `set_neighbour`, `remove_neighbour`: write and delete a permanent IPv4 entry, choosing the interface and reading the result back.                                                   |
| `scan.py`              | `arp_scan`, `find_ip_by_mac`, `local_networks`, `sweep_scope`. Sweep, then read what the kernel learned.                                                                            |
| `subnet.py`            | `subnet_info`, composing interfaces, routes and the stored lease.                                                                                                                   |
| `portscan.py`          | `scan_ports`, `ascan_ports`, `syn_scan`, `parse_ports`.                                                                                                                             |
| `banner.py`            | `grab_banners`, `agrab_banners`: connect, read the first line, optionally say goodbye, and close, all on one connection per host.                                                   |
| `snmp.py`              | `read_snmp_system`, `aread_snmp_system`: one SNMP GET of the system group per host on a connected UDP socket, re-asking under v1 without a value the agent lacks.                   |
| `mtu.py`               | `path_mtu`, by kernel query on Linux and by bisection elsewhere.                                                                                                                    |
| `wol.py`               | `wake_on_lan` and the magic packet it builds (`build_magic_packet`).                                                                                                                |
| `dhcp.py`              | `observe_dhcp`, `observe_dhcp_session`, `observe_dhcp_first_reachable`, `dhcp_capture_available`: the capture loop, the quiet window and the platform dispatch.                     |
| `resolve.py`           | `resolve`, `resolve_one` (returns a `ResolvedTarget` named tuple), `reverse_dns`, `family_of`, and the IPv6 zone helpers.                                                           |
| `factory.py`           | `make_transport`, `make_async_transport`, `icmp_available`, and the hop-walk `make_hop_transport` / `make_async_hop_transport`. The only `sys.platform` branch in the probing path. |

### Core

| Module        | Role                                                                                                                                                                                                    |
|---------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `errors.py`   | `IPScoutError` and its subclasses; `could_not_ask`, `refused_arguments`, `validation_problems`; `setcap_command`, which takes a `LinuxCapability`. Imports nothing from the package.                    |
| `models.py`   | Frozen result models, the `str`-subclass enums, the bounded field types and the shared argument validators. `NeighbourChange.refused_by_kernel` builds the error for a refused static-neighbour change. |
| `ports.py`    | `EchoResult`, `EchoTransport`, `AsyncEchoTransport`, `PacketCapture`, `CAPTURE_RECEIVE_BUFFER`. The seams.                                                                                              |
| `packet.py`   | ICMP encode and decode. Total functions over bytes: no sockets, no clock, no I/O.                                                                                                                       |
| `service.py`  | `PingRequest`, `run_ping`, `arun_ping`. Probe sequencing and aggregation.                                                                                                                               |
| `netlink.py`  | Message and attribute walkers and encoders, and the acknowledgement reader, for the Linux route and neighbour backends.                                                                                 |
| `bsdroute.py` | Routing-message and `sockaddr` walkers and encoders for the macOS backends, plus `sysctl`. `split_sockaddrs` returns a named `SockaddrSet`.                                                             |
| `arp.py`      | ARP and NDP codecs, testable without the privilege the sockets need, plus the shared MAC helpers.                                                                                                       |
| `bootp.py`    | BOOTP/DHCP reply codec, separate from the capture for the same reason.                                                                                                                                  |
| `bpf.py`      | BSD packet filter ioctl encoding and record splitting, shared by two backends.                                                                                                                          |
| `tcpsyn.py`   | TCP SYN codec and its pseudo-header checksum, for the half-open scan.                                                                                                                                   |
| `deadline.py` | `within`, `failure_reason`, `seconds_left`, `blocking_wait`: one deadline across several awaits or blocking reads.                                                                                      |
| `snmpber.py`  | BER encode of an SNMP GET and a structural parse of the reply. Total functions over bytes, like `packet.py`.                                                                                            |
| `pool.py`     | `gather_bounded`: a fixed worker pool, so a long work list never becomes one Task per item.                                                                                                             |
| `sockerr.py`  | `is_refusal`: one reading of a refused connect across every platform's spelling, shared by every module that connects.                                                                                  |
| `unixio.py`   | `fcntl_module`, `packet_family`: typed access to Unix-only `fcntl` and `AF_PACKET`.                                                                                                                     |

### Platform backends

| Module                  | Role                                                                                                                                                  |
|-------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|
| `transport_posix.py`    | ICMP over the unprivileged datagram socket, sync and asyncio, plus the raw-socket fallback and the permission diagnosis.                              |
| `transport_windows.py`  | ICMP through `IcmpSendEcho` / `Icmp6SendEcho2`, plus the executor-backed async variant.                                                               |
| `transport_tcp.py`      | Reachability by full TCP connect. Never selected automatically.                                                                                       |
| `interfaces_posix.py`   | `getifaddrs`, handling the Linux/BSD `sockaddr` disagreement.                                                                                         |
| `interfaces_windows.py` | `GetAdaptersAddresses`.                                                                                                                               |
| `winapi.py`             | ctypes bindings for `iphlpapi.dll`. Imports safely on every platform.                                                                                 |
| `routes_linux.py`       | Netlink `RTM_GETROUTE` for one route, and a table dump for the default.                                                                               |
| `routes_macos.py`       | `RTM_GET` on a routing socket, matched on pid and sequence because the socket is shared.                                                              |
| `routes_windows.py`     | `GetBestRoute2`, and `GetIpForwardTable2` for the zero-length prefix.                                                                                 |
| `neighbours_linux.py`   | `RTM_GETNEIGH` for both families in one dump; `AF_PACKET` ARP and raw ICMPv6 for the active path; `RTM_NEWNEIGH` / `RTM_DELNEIGH` for a static entry. |
| `dhcp_linux.py`         | `AF_PACKET` bound to `ETH_P_IP`, plus the `PACKET_ADD_MEMBERSHIP` promiscuous join that drops with the socket.                                        |
| `dhcp_windows.py`       | A raw IPv4 socket put into promiscuous receive with `SIO_RCVALL`; no driver, but a weaker promise.                                                    |
| `dhcp_macos.py`         | A `/dev/bpf` device bound to one interface, buffering the several frames each read returns; refuses a `bridge<N>` interface (`bridge_refusal`).       |
| `neighbours_macos.py`   | `NET_RT_FLAGS` sysctl dump; BPF for the active path; `RTM_ADD` / `RTM_DELETE` for a static entry (measured as root on a macOS runner VM).             |
| `neighbours_windows.py` | `GetIpNetTable2`; `SendARP` and `ResolveIpNetEntry2` for the active path; `CreateIpNetEntry2` / `DeleteIpNetEntry2` for a static entry.               |
| `leases_linux.py`       | systemd-networkd and dhclient lease stores. Reads a file; sends no DHCP traffic.                                                                      |

### CLI adapter

| Module              | Role                                                                         |
|---------------------|------------------------------------------------------------------------------|
| `cli.py`            | The rich-click group, twenty-three subcommands, `_emit` and `_fail`, `main`. |
| `serialize.py`      | `to_jsonable` and `dumps` at the output boundary.                            |
| `typed_click.py`    | Typed facade over rich-click's partially-typed decorators.                   |
| `__main__.py`       | `python -m ipscout`.                                                         |
| `__init__conf__.py` | Static package metadata, kept in sync with `pyproject.toml` by automation.   |

---

## Result models

Every model is frozen with `extra="forbid"`. A probe result records something that already happened,
and mutating it can only make it disagree with reality.

| Model                   | Fields                                                                                                                                                                                                                                                          |
|-------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `ResponseObject`        | `target`, `reached`, `ip`, `number_of_pings`, `rtts_ms`, `packets_sent`, `packets_received`, `family`, `method`, `error`, plus the computed `time_min_ms`, `time_avg_ms`, `time_max_ms`, `jitter_ms`, `n_packets_lost`, `packets_lost_percentage`, `str_result` |
| `TraceHop`              | `ttl`, `address`, `rtt_ms`, `reached`, `hostname`                                                                                                                                                                                                               |
| `Interface`             | `name`, `index`, `ipv4`, `ipv6`, `mac`, `is_up`, `is_loopback`, `mtu`                                                                                                                                                                                           |
| `InterfaceAddress`      | `address`, `prefix_len`                                                                                                                                                                                                                                         |
| `Neighbour`             | `ip`, `mac`, `interface`, `state`, `family`, plus the computed `scoped`                                                                                                                                                                                         |
| `MacLookup`             | `ip`, `mac`, `scope`, `via_ip`, `interface`, `method`                                                                                                                                                                                                           |
| `RouteInfo`             | `gateway`, `interface`, `source`                                                                                                                                                                                                                                |
| `LeaseInfo`             | `dhcp_server`, `router`, `dns_servers`, `domain`, `obtained`, `expires`                                                                                                                                                                                         |
| `SubnetInfo`            | `interface`, `address`, `prefix_len`, `network`, `family`, `broadcast`, `gateway`, `dns_servers`, `domain`, `dhcp_server`, `lease_obtained`, `lease_expires`, `mtu`                                                                                             |
| `SweepScope`            | `limit`, `networks`, `skipped`, plus the computed `complete`                                                                                                                                                                                                    |
| `FindIpReport`          | `mac`, `addresses`, `scanned`, `scope`                                                                                                                                                                                                                          |
| `RemoveNeighbourReport` | `ip`, `interface`, `removed`                                                                                                                                                                                                                                    |
| `Banner`                | `host`, `port`, `state`, `line`, `error`                                                                                                                                                                                                                        |
| `SnmpSystem`            | `host`, `state`, `uptime_seconds`, `name`, `description`, `object_id`, `error`                                                                                                                                                                                  |
| `PortResult`            | `port`, `state`                                                                                                                                                                                                                                                 |
| `PortScanReport`        | `host`, `method`, `ports`                                                                                                                                                                                                                                       |
| `MtuReport`             | `target`, `mtu`                                                                                                                                                                                                                                                 |
| `WakeReport`            | `mac`, `broadcast`, `port`, `sent`                                                                                                                                                                                                                              |
| `ObserveDhcpReport`     | `mac`, `interface`, `addresses`, `timeout`, `settle`                                                                                                                                                                                                            |
| `CapabilityReport`      | `icmp_ipv4`, `icmp_ipv6`, `traceroute`, `dhcp_capture`                                                                                                                                                                                                          |
| `ReachabilityReport`    | `target`, `reachable`                                                                                                                                                                                                                                           |
| `ResolveReport`         | `target`, `addresses`                                                                                                                                                                                                                                           |
| `ReverseDnsReport`      | `ip`, `hostname`                                                                                                                                                                                                                                                |
| `PackageInfo`           | `name`, `version`, `title`, `homepage`, `author`, `shell_command`                                                                                                                                                                                               |
| `JsonEnvelope`          | `ok`, `command`, `data`, `error`, `skipped`                                                                                                                                                                                                                     |
| `JsonError`             | `type`, `message`                                                                                                                                                                                                                                               |

Every `*Report` model, `PortResult`, `PackageInfo`, `JsonEnvelope` and `JsonError` is built only by
the CLI as a JSON payload; the others are what the library callables return.

Two model decisions worth knowing:

**Derived values are `@computed_field`, not plain properties.** The average round trip, the loss
percentage and the summary line are computed. A plain `@property` is invisible to serialisation, so
`model_dump()` would silently drop exactly the numbers a caller wants while producing a payload that
looks complete. Declaring them as computed fields puts them in the dump by construction.

**The enums subclass `str`.** Their members are strings, so the wire bytes are unchanged and no
conversion happens at the boundary. `StrEnum` is the modern spelling but arrived in 3.11, and this
package supports 3.10.

---

## Observing DHCP

One of the capabilities here that need elevation, and the only one that reads
traffic addressed to other hosts. Three decisions are
load-bearing and each was measured rather than reasoned:

- **Promiscuous mode is on by default.** On a bridge a reply is forwarded to
  the guest's own port and never reaches the bridge device's receive path. It
  is only visible without promiscuous mode if the client set the broadcast
  flag, which Windows does and Linux generally does not. Measured on a real
  bridge: every reply to a booting Linux guest was unicast. Without it the
  backend sees only the broadcast requests, all of which carry no address, and
  reports a healthy machine as absent.
- **It joins with `PACKET_ADD_MEMBERSHIP`, not `SIOCSIFFLAGS`.** The kernel
  reference-counts the membership and drops it when the socket closes, even on
  an abrupt exit. The ioctl form leaves the interface promiscuous forever if
  teardown is missed.
- **Any `BOOTREPLY` with a non-zero `yiaddr` counts**, whatever its message
  type. A real capture showed `OFFER, OFFER, ACK, OFFER, ACK` for one address;
  duplicates de-duplicate regardless, so a narrower filter buys no precision
  and can only lose addresses.

The three backends are NOT equivalent, and the shared function name must not be
read as saying they are. `AF_PACKET` bound to a Linux bridge sees the frames
the bridge forwards to its guests, which is the case the feature was built for.
A BPF device bound to a macOS bridge does not: it sees only frames delivered to
this host (measured: nothing without a bridge address, with one only
broadcasts, never a reply unicast to the guest), so `dhcp_macos.open_capture`
refuses a `bridge<N>` interface and names the guest's member port, where the
whole exchange is visible. `SIO_RCVALL` sees what reaches this host's own
interface; on a Hyper-V virtual switch that excludes other guests unless the
port mirrors. Windows also delivers bare IPv4 packets with no link header, which
the codec already accepts because it detects that shape from the data rather
than from `sys.platform`.

Which platforms CI can actually exercise is the inverse of the intuitive guess,
and it was measured rather than assumed: `windows-latest` runs elevated, so the
Windows backend is covered on every push, while `ubuntu-latest` (euid 1001) and
`macos-latest` (euid 501) are unprivileged and always skip theirs.
`tests/test_dhcp_capability_probe.py` records that per runner.

Linux is exercised on a developer box as root and against a real bridge, and
Windows on every CI push. The macOS backend runs only in the `host_mutating`
tests, as root on a macOS runner VM: `tests/test_dhcp_macos_live.py` captures
offers written onto a `feth` pair, and `tests/test_dhcp_macos_bridge_live.py`
watches a real macOS DHCP client's handshake from its member port of a bridge
and checks the bridge itself is refused. `tests/test_dhcp_macos_vmnet_live.py`
boots a QEMU guest on `vmnet-shared` (macOS makes the bridge and serves DHCP) and
checks the capture on the guest's member port returns the address macOS leased
it; it needs `qemu-system-x86_64`, and runs on both Intel (`-accel hvf`) and
Apple Silicon (`-accel tcg`) runners. Its ioctl encoding is also pinned
against the values in `<net/bpf.h>` and its record splitting against hand-built
buffers on every platform. It has not run on a physical network card.

---

## The error contract

| Exception                     | Meaning                                                       | Would root help |
|-------------------------------|---------------------------------------------------------------|-----------------|
| `IPScoutError`                | Base class. Catch this for the whole family.                  | n/a             |
| `IPScoutPermissionError`      | The process lacks a privilege the operation needs.            | yes             |
| `IPScoutResolutionError`      | The target could not be turned into an address.               | no              |
| `IPScoutUnsupportedError`     | No backend implements this here.                              | no              |
| `IPScoutSweepError`           | Base of the two below. Catch this for either sweep refusal.   | no              |
| `IPScoutSweepTooWideError`    | Nothing was left to sweep once the address bound was applied. | no              |
| `IPScoutSweepIncompleteError` | A sweep left a network out and matched nothing in the rest.   | no              |

Keeping these apart is the point of `errors.py`: a missing ICMP permission and an unreachable
host call for different responses from the caller, so collapsing both into `reached=False` would
throw away the distinction that matters.

The two sweep refusals also derive from `ValueError`, so a caller catching `ValueError` from a
sweeping callable catches them too. They are the one place where a *result* decides whether something
raises: a sweep that covered everything and found nothing has an answer, while one that skipped a
network has only a smaller answer, and returning the same empty list for both would present the
weaker finding as the stronger one.

Permission messages name the concrete remediation rather than reporting refusal, because the fix
differs per platform and per operation. `is_reachable` and `ais_reachable` are the deliberate
exceptions to the whole contract: they never raise and always fall back to TCP, documented on their
own docstrings so nobody mistakes them for `ping(...).reached`.

---

## Testing approach

Tests drive the real modules through their real seams. A transport is injected as a constructor
argument, so the probing logic is exercised with an in-process fake rather than with a patched
module attribute. The suite uses no `mock.patch`. Its `monkeypatch` calls sit at external edges
(the stdlib `socket` functions, `os.open`, `sys.argv` for the `python -m` entry-point test, and one
environment variable); nothing of the package itself is patched. Where a check needs fixed data
that the host would otherwise supply, such as the neighbour cache, the selection is a pure function
taking that data (`scan.addresses_held_by`, `scan.entries_in_scope`), and the public call is
checked against the host's real data with an invariant that holds whatever it contains.

`packet.py` is a set of total functions over bytes, so the protocol layer is fully testable without
a network, without privileges and without a particular operating system. `winapi.py` structure
layouts are pinned by `tests/test_winapi_layout.py`, which runs on any platform because fixed-width
integer types make the layouts identical everywhere.

Doctests run under `--doctest-modules`, so the examples in the source are tests.

**Coverage gate:** `fail_under = 85` over `src/ipscout`. The single-platform backends
(`transport_posix`, `transport_windows`, `interfaces_posix`, `interfaces_windows`, the three
`routes_<os>`, the three `neighbours_<os>`, the three `dhcp_<os>` and `leases_linux`) are omitted
from the percentage, not from testing. Each is exercised by
per-OS marked suites in the CI matrix, but each can only execute on one platform, so leaving them
in makes every backend report as dead weight on the platforms that cannot run it and sinks the gate
on every OS at once.

**Markers:** `os_agnostic`, `os_windows`, `os_macos`, `os_posix`, `os_linux`, `local_only`,
`integration` (reaches a real external network), `host_mutating` (changes this host's network
state; runs only with `IPSCOUT_HOST_WRITE_TESTS=1` and the privilege to do it).

The capture backend follows the same split. `bootp.py` decodes frames and needs nothing, so every
wire-format story runs unprivileged on every platform; `dhcp.py` is driven through the
`PacketCapture` protocol in `ports.py` with an in-process double, so the ordering, the quiet
window, the teardown and the error split are all exercised without a socket. The frames those
tests replay are real, captured off a bridge during a guest's cold boot, so the codec is measured
against the wire rather than against an idea of it. `tests/test_dhcp_capability_probe.py` follows
the `test_ttl_capability_probe.py` pattern: it reports what each platform can actually do and never
fails a build.

---

## Security considerations

- **No subprocess, ever.** Nothing is spawned, so there is no shell quoting, no `PATH` lookup and no
  locale-dependent output parsing anywhere in the package.
- **No elevation on the default paths.** The raw-socket fallback exists so a root process keeps
  working, never as the first choice.
- **Foreign replies are discarded.** The payload token stops another process's ICMP reply being
  counted as an answer to a probe this one never sent.
- **Bounds-checked structure walking.** `interfaces_posix.py` validates every field before reading
  it, because it walks memory handed over by libc; a malformed entry is skipped rather than trusted.
- **Fixed-width ctypes.** `c_ulong` is 4 bytes on Windows and 8 on 64-bit Linux, so every Windows
  structure field is declared with an explicit width. That keeps layouts identical everywhere and
  lets tests assert the sizes from Linux.
- **One capability reads other hosts' traffic, and says so.** `observe_dhcp` is the only thing
  here that captures frames not addressed to this host, and it puts the interface into promiscuous
  mode to do it. It is opt-in per call, the capture never transmits, on Linux the socket is bound
  to `ETH_P_IP` so the kernel hands over nothing else, and replies are matched on the hardware
  address the caller named. On Linux the promiscuous join is reference-counted by the kernel and
  released when the socket closes, so a crashed process cannot leave the interface promiscuous.
- **Captured frames are scrubbed before they become fixtures.** A DHCP option block carries the
  site's routers, DNS and NTP servers and its internal domain (options 3, 6, 15, 42, 54, 119), none
  of which a header-level rewrite touches. The checked-in fixture's options are truncated to the
  message type, and a test asserts that, so a richer capture cannot be added without noticing.
- **Dependency hygiene.** `pip-audit` and `bandit` run in CI; `codecov-cli` is commented out rather
  than deleted, because its `click<8.3.0` pin would drag click below the CVE-2026-7246 fix.

---

## Quick reference

```python
import ipscout

ipscout.ping("127.0.0.1", 2, interval=0)  # -> ResponseObject
ipscout.ping_many(["127.0.0.1", "::1"], times=1)  # -> dict[str, ResponseObject]
ipscout.is_reachable("127.0.0.1")  # -> bool, never raises
ipscout.traceroute("192.0.2.1", max_hops=10)  # -> list[TraceHop]
ipscout.resolve("localhost")  # -> list[str]
ipscout.reverse_dns("127.0.0.1")  # -> str | None
ipscout.local_interfaces()  # -> list[Interface]
ipscout.icmp_available()  # -> bool
```

```bash
ipscout ping 127.0.0.1 -c 2
ipscout --json ping 127.0.0.1 -c 1
ipscout --json-bare capabilities
python -m ipscout --help
```
