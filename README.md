# Pktbite

Pktbite is a terminal packet viewer for live interfaces and offline pcap/pcapng files. It works over SSH, keeps capture and recording independent of screen refreshes, and can export matching packets without opening a terminal UI.

## Build

Use a current stable Rust toolchain. On Unix, install the libpcap development package first (`libpcap-dev` on Debian/Ubuntu, `libpcap-devel` on Fedora, `libpcap` on Arch). On Windows, the default build supports file analysis and export without a capture driver.

```sh
cargo build --release --locked
# Run directly, or put target/release on PATH for the commands below.
target/release/pktbite --testall
```

For Windows live capture, install Npcap, put the matching Npcap SDK library directory (for example `Lib\x64` for 64-bit MSVC) on the linker's `LIB` path, and build with `cargo build --release --locked --features npcap`. The driver must also be available at runtime.

Live capture needs permission to open the selected devices. Use only interfaces you are authorized to monitor. Offline analysis and `--testall` need no capture privileges. The self-check uses temporary local traffic records, not your network.

## Quick start

```sh
pktbite -r trace.pcapng
pktbite -r trace.pcap -Y 'tcp.port == 443 or dns' --export selected.pcapng
pktbite -r trace.pcapng --local-ip 192.0.2.10 -Y 'dns.response' --export responses.csv
pktbite -r trace.pcapng -Y 'tcp.analysis.retransmission' --export retransmissions.json

pktbite --list-devices
pktbite                         # choose an interface and capture preset
pktbite --multi                 # Space selects interfaces; Enter accepts
pktbite -i eth0 --no-filter-prompt
pktbite -i eth0 -i eth1 --filter 'udp port 53' -w dns.pcapng
pktbite -i eth0 --filter 'tcp' -w traffic.pcapng --rotate-bytes 268435456 --rotate-seconds 3600
```

`--filter` is **capture BPF**. It runs before packets enter Pktbite. `-Y` / `--display-filter` and `/` control the **display** and filtered exports, not what `-w` records. The dashboard covers all analyzed packets, and Follow Stream looks at the whole retained session, not only visible rows.

Interactive use requires a terminal on stdin and stdout. For a script, combine `--read` and `--export`. The batch path reads once, analyzes both sides before filtering, and skips the interactive file index. A failed read, invalid filter, empty result or existing output path returns a nonzero status without publishing a partial export.

## Packet list

| Key | Action |
| --- | --- |
| `↑` / `↓`, `k` / `j`, `PgUp` / `PgDn` | Move selection; stop following new packets |
| `Home` / `End`, `f` | First / last packet; toggle following the tail |
| `g` | Go to a visible packet number, not a display row |
| `Enter` | Open packet fields and linked hex/ASCII bytes |
| `v` | Toggle the list preview (beside the table on wide screens, below it on tall screens) |
| `/`, `x` | Edit / clear the display filter. `↑` / `↓` recall recent filters; `Ctrl+U` clears input |
| `F` or `Ctrl+F`, `n` / `N` | Search the view; next / previous match, wrapping once |
| `m` or `Space`, `M` | Mark a packet; toggle marked-only view |
| `a` or `Tab`, `t` | Open the overview or conversations |
| `K` | View driver and interface drops, source, recorder and overflow counters |
| `s` | Follow the selected TCP or UDP session |
| `y` | Copy the packet summary and captured hex bytes |
| `p` | Freeze / resume the view. Live capture and recording **continue**. Offline indexing pauses |
| `r` | Stop live capture, drain queued packets and flush; restart on the same devices |
| `c` | Confirm clearing the live window. This does not erase the recording |
| `e` | Export matching packets to a new `.pcapng`, `.pcap`, `.csv` or `.json` file |
| `C`, `R`, `P` | Change columns, add a color rule, save a new profile |
| `Esc` | Cancel input or an operation; go back; clear conversation focus or marked-only mode |
| `?` / `F1`, `q`, `Ctrl+C` | Help, quit from the list, quit from any pane |

Packet numbers do not change when a filter is applied or the live window rolls over. An expired selection is reported instead of silently reusing its old row. Detail, stream, input and export operations hold the displayed window steady. On resume, a live selection may have expired. Marks follow packet IDs and expire with the live window.

### Packet details

Use `↑` / `↓` to select a field and `←` / `→`, `Space` or `Enter` to fold or expand layers. `Tab` switches between fields and bytes. Moving the byte cursor selects the corresponding field; moving through fields highlights the encoded range in both hex and ASCII. `n` / `N` move between packets. `y` copies the selected value or highlighted bytes.

Windows uses the system clipboard. Unix sends an OSC 52 request; over SSH your terminal must permit clipboard writes. Use export for large packets. Copied data, captures, raw streams and saved filter history can contain sensitive information.

### Dashboard and expert findings

`Tab` cycles through overview, conversations, endpoints, interfaces, TCP/DNS timing and expert findings. Select a conversation and press `Enter` to focus the packet list. `Enter` on a finding jumps to the packet if it is still available and visible. `Esc` returns to the list.

Rates are packets per second and **bits** per second. The I/O graphs use one-second bins for the recent minute. Offline rates use the capture clock, not replay speed. The list time is UTC; packet details and structured exports retain the epoch timestamp at nanosecond resolution.

Direction uses capture metadata, cooked link headers or known local IP addresses. Pass `--local-ip` repeatedly for offline files or extra local addresses. Traffic without enough evidence stays `unknown`. Driver counters vary by platform; unavailable counters are not evidence of zero loss. Window evictions and driver drops are reported separately.

TCP retransmission, out-of-order, duplicate ACK, zero-window and ACK RTT observations are estimates from the packets seen. DNS response times require a matching query. Packet loss, missing directions, offload and mid-session captures affect these estimates. Session tracking and rankings are bounded; the dashboard is not a complete historical flow database.

### Follow Stream

`Tab` changes direction, `x` switches ASCII/hex, `/` searches for text or `hex:00 ff`, `n` / `N` repeat, and `w` saves raw payload to a new file. TCP data is ordered separately by sequence number in each direction, ignoring repeated bytes and exposing gaps. Searches do not match across missing data. Missing bytes are **not** filled on save. With both directions selected, TCP saves A→B followed by B→A, not an interleaved transcript. UDP follows datagram arrival order.

A live stream only includes bytes still in the displayed window. Reopen the full recording to inspect older bytes. For large streams, the viewer enforces memory and segment limits rather than silently truncating a reconstruction.

## Display filters and search

The display language is a subset of familiar packet-analysis expressions, not a full Wireshark or BPF parser. Use parentheses and `and`, `or`, `not`. A malformed expression leaves the previous filter active and keeps the editor open. Bare unrecognized words are text searches; quote literal text when it resembles a field.

```text
tcp dport 443
udp.port == 53 and not dns.response
ip.src == 192.0.2.1 or ipv6.dst == 2001:db8::1
(tcp.flags.syn and not tcp.flags.ack) or tcp.analysis.retransmission
tcp.analysis.ack_rtt > 100ms or dns.time > 250ms
frame.len > 1500 and vlan.id == 42
frame.cap_len < 64 or malformed
iface == "eth0" and tcp.stream == 37
payload contains "GET "
```

Other fields include `host`, `src`, `dst`, `sport`, `dport`, `frame.number`, `tcp.seq`, `tcp.ack`, `tcp.window`, `tcp.len`, `tcp.analysis.duplicate_ack`, `tcp.analysis.out_of_order`, `tcp.analysis.zero_window`, `dns.id`, `dns.rcode`, `info` and `app`. Use explicit `ns`, `us`, `ms` or `s` for time comparisons. The stream number is the first observed packet number of that session.

`F` searches without changing the filter. Enter plain text, `hex:de ad be ef` for raw frame bytes, or `filter:tcp.flags.syn` for a predicate. The search, stream and export commands wait for the initial index and current filter pass to finish. `Esc` cancels a running scan or export.

## Columns, colors and profiles

Use `C` for a comma-separated list of column names, `R` for a `color:filter` rule and `P` to save a new JSON profile. Rules are tried in order, first match wins. `-` clears custom rules. A profile contains column order, colors, preview preference, active display filter and recent successful filters. It does not store packet data or automatically change capture settings.

```sh
pktbite -r trace.pcapng --columns no,time,proto,src,dst,rtt,dns_time,info \
  --color-rule 'red:tcp.analysis.retransmission' --color-rule 'yellow:malformed'
pktbite --profile investigation.json -r trace.pcapng
```

Available columns: `no`, `time`, `iface`, `proto`, `len`, `src`, `dst`, `info`, `caplen`, `direction`, `sport`, `dport`, `stream`, `rtt`, `dns_time`, `vlan`, `flags`, `seq`, `ack`, `linktype`, `expert`. Narrow terminals hide lower-priority default columns. Custom columns are laid out in the requested order as space permits.

## Recording and storage

- `-w` / `--write` records accepted live packets to a **new** file. Use `.pcapng` for multiple interfaces, interface names and direction metadata. Classic pcap represents only one interface/link type. Files are never opened for overwrite. Capture or recording failure is reported; a failed writer is not silently restarted.
- `--rotate-bytes` and `--rotate-seconds` apply to `--write`. The first limit reached starts the next file on a whole-packet boundary, using packet timestamps. `trace.pcapng` is followed by `trace.0002.pcapng`, `trace.0003.pcapng`, etc. A single large packet can exceed the size threshold. Rotation does not delete older recordings.
- The live window defaults to 10,000 packets (`--buffer-size`, maximum 1,000,000) and also has a 256 MiB captured-byte limit. `--snaplen` defaults to 262,144 bytes and `--kernel-buffer` to 4 MiB per interface. `--promisc` is opt-in.
- By default, evictions spill to a private directory under the system temporary directory. `--spill-dir DIR` changes the parent; `--no-spill` disables this without disabling `--write`. Spill is rolling storage, **not a lossless archive**. It uses roughly 8 MiB segments, budgets up to 10% of the volume and prunes oldest segments under space pressure. The UI reports retained, pruned and discarded counts.
- On exit, keep overflow segments, back them up with the in-memory tail into a new directory (`merged.pcapng`), or delete them. Keeping the segments alone does **not** save the tail. For complete recording, use `--write` from the start. A failed backup does not delete its source segments.
- Offline files are read sequentially in short indexing steps. Packet bytes are read on demand, and large indexes use temporary disk pages. The live ring limit does not discard earlier packets from an offline file. Do not modify the capture while it is open. Input records above 16 MiB are rejected; a truncated record reports its frame and read offset.
- JSON is an array and CSV includes a header. Both contain packet metadata, endpoint and protocol fields, flags, timing, summary and findings rather than raw payload. Use pcapng for bytes. Store `timestamp_ns` in a 64-bit integer; floating-point JSON readers may round large values.

## Protocol coverage and limits

Pktbite understands Ethernet, stacked VLAN tags, Linux cooked v1/v2, loopback and raw IP, ARP, IPv4, IPv6 extension headers, TCP options, UDP, ICMP and ICMPv6. On-demand dissection includes length checks and checksum diagnostics where enough data is available. Unknown link types remain inspectable as raw bytes.

Application dissection includes DNS, mDNS, LLMNR, DHCP/DHCPv6 and NTP. It also recognizes selected TLS handshakes and SNI, HTTP/1 request or response lines, the HTTP/2 connection preface, QUIC long headers, SSH identification, MQTT and RDP headers. These are bounded, packet-level dissections, not complete application decoders. Follow Stream reassembles TCP payload for inspection; it does not re-run application dissectors across segments. There is no IP fragment reassembly or traffic decryption.

## License

---

Contributions and issue reports welcome once the project is published.
This project is build by AI. but It’s quite useful, so I’m releasing it for others to use.
