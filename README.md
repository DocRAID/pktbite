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

Without Npcap, use Windows [Packet Monitor](https://learn.microsoft.com/windows-server/networking/technologies/pktmon/pktmon) in an elevated terminal, then open the converted capture with the default build:

```powershell
pktmon start --capture --comp nics --pkt-size 0 --file-name trace.etl
# Stop when the desired interval has been captured.
pktmon stop
pktmon etl2pcap trace.etl --out trace.pcapng
pktbite -r trace.pcapng
```

This is offline analysis, not a live Pktbite interface. [Conversion](https://learn.microsoft.com/windows-server/administration/windows-commands/pktmon-etl2pcap) loses drop reasons and component context. If several components observed the same traffic, use `--component-id` during conversion to isolate one observation point.

Live capture needs permission to open the selected devices. Use only interfaces you are authorized to monitor. Offline analysis and `--testall` need no capture privileges. The self-check uses temporary local traffic records, not your network.

## Quick start

```sh
pktbite -r trace.pcapng
pktbite -r trace.pcap -Y 'tcp.port == 443 or dns' --export selected.pcapng
pktbite -r trace.pcapng --local-ip 192.0.2.10 -Y 'dns.response' --export responses.csv
pktbite -r trace.pcapng -Y 'tcp.analysis.retransmission' --export retransmissions.json
pktbite -r trace.pcapng --analysis deep -Y 'ip.reassembled or tcp.reassembled'
pktbite -r trace.pcapng --analysis lightweight --time relative

pktbite --list-devices
pktbite                         # choose an interface and capture preset
pktbite --multi                 # Space selects interfaces; Enter accepts
pktbite -i eth0 --no-filter-prompt
pktbite -i eth0 -i eth1 --filter 'udp port 53' -w dns.pcapng
pktbite -i eth0 --filter 'tcp' -w traffic.pcapng --rotate-bytes 268435456 --rotate-seconds 3600
```

`--filter` is **capture BPF**. It runs before packets enter Pktbite. `-Y` / `--display-filter` and `/` control the **display** and filtered exports, not what `-w` records. The dashboard covers all analyzed packets, and Follow Stream looks at the whole retained session, not only visible rows.

Interactive use requires a terminal on stdin and stdout. For a script, combine `--read` and `--export`. The batch path reads once, analyzes both sides before filtering, and skips the interactive file index. A failed read, invalid filter, empty result or existing output path returns a nonzero status without publishing a partial export.

## Analysis levels

Choose `--analysis` for live capture, offline navigation or batch export. Opening packet details still decodes the selected frame on demand. This does not run historical analysis retroactively. Filters and color rules that require a higher level are rejected rather than returning misleading empty results.

| Level | Background analysis |
| --- | --- |
| `capture` | Frame metadata, wire traffic and raw frame searches. No network header parsing |
| `lightweight` | Link, network and transport headers, including available fields from short TCP headers |
| `standard` (default) | Packet-level applications, transport sessions, TCP/DNS timing, Expert and Follow Stream |
| `deep` | Also verify checksums, reassemble IP fragments and follow selected application message boundaries across TCP segments |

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
| `K` | Inspect analysis lag, deferred frames, kernel and interface drops, queue pressure and storage counters |
| `s` | Follow the selected TCP or UDP session |
| `y` | Copy the packet summary and captured hex bytes |
| `p` | Freeze / resume the view. Live capture and recording **continue**. Offline indexing pauses |
| `r` | Request a stop without blocking the screen. After draining, press again to reopen the same devices with refreshed addresses |
| `c` | Confirm clearing the live window. This does not erase the recording |
| `e` | Export matching packets to a new `.pcapng`, `.pcap`, `.csv` or `.json` file |
| `C`, `R`, `P` | Change columns, add a color rule, save a new profile |
| `←` / `→`, `T` | Scroll packet columns; cycle UTC, epoch and relative time |
| `Esc` | Cancel input or an operation; go back; clear conversation focus or marked-only mode |
| `?` / `F1`, `q`, `Ctrl+C` | Help; `q` goes back from a pane or quits from the list; `Ctrl+C` quits from any pane |

Packet actions target the last highlighted packet, even while filtering or following live traffic. A new filter keeps the original selection if it still matches. An expired selection is reported instead of silently reusing its row. Detail, stream, input and export operations hold the displayed window steady. On resume, a live selection may have expired. Marks follow packet IDs and expire with the live window.

The live header separates acquisition, processing and recording. `K` shows queue pressure, deferred work, lag and storage progress. Live acquisition and processing rates use elapsed time, not packet timestamps. Timestamp lag is unavailable without suitable packet times. Driver and interface drop counts can overlap; do not add them together. `?` indicates unavailable drop statistics. Previously reported drops survive capture restarts.

`Esc` cancels a job, including export or stream save during final synchronization. Cancellation prevents publication. The OS may still need to finish the current write before the temporary file can be removed. During stream reconstruction, `q` from packet details goes back without stopping capture.

### Packet details

Use `↑` / `↓` to select a field and `←` / `→`, `Space` or `Enter` to fold or expand layers. `Tab` switches between fields and bytes. Moving the byte cursor selects the corresponding field; moving through fields highlights the encoded range in both hex and ASCII. `n` / `N` move between packets. `y` copies the selected value or highlighted bytes.

Press `a` **in details** to replace the display filter with the selected protocol or field, for example `tcp.dstport == 443` or the transaction ID of one particular DNS message. Not all fields have a filter. Unavailable fields and analysis-level mismatches leave the current view unchanged. Use `x` in the packet list to clear the filter.

Reassembled and calculated fields have no single span in the captured frame. They do not highlight unrelated bytes. Byte focus copies only the selected bytes. Windows uses the system clipboard. Unix sends an OSC 52 request; over SSH your terminal must permit clipboard writes. Large selections may exceed the clipboard or terminal limit; use export instead. Copied data, captures, raw streams and saved filter history can contain sensitive information.

### Dashboard and expert findings

`Tab` cycles through overview, conversations, endpoints, interfaces, TCP/DNS timing and expert findings. Select a conversation and press `Enter` to focus the packet list. `Enter` on a finding jumps to the packet if it is still available and visible. `Esc` returns to the list.

When live rankings change, selection follows the chosen conversation rather than its row. Durations retain fractional units so short latencies are distinguishable.

Overall and per-interface rates use a sliding second of wire traffic, in packets and **bits** per second. The I/O graphs use one-second bins for the recent minute. Offline rates use the capture clock, not replay speed. Untimed pcapng records contribute to totals but not rates or timing samples. A timestamp of zero is a real timestamp. The Interfaces tab separates Linux cooked v2 interface indices; TCP / DNS also shows reassembly and suspect checksum counts in deep mode.

Direction uses capture metadata, cooked link headers or known local IP addresses. Pass `--local-ip` repeatedly for offline files or extra local addresses. Traffic without enough evidence stays `unknown`. Driver counters vary by platform; unavailable counters are not evidence of zero loss. Window evictions and driver drops are reported separately.

TCP retransmission, out-of-order, duplicate ACK, zero-window and ACK RTT observations are estimates from the packets seen. A repeated opening SYN does not by itself start a new session. A short capture can still supply sequence numbers and connection flags, but cannot establish missing payload lengths. Follow Stream excludes probes before the SYN data boundary.

`tcp.window` is the raw header value. `tcp.window_bytes` uses negotiated scaling when known; SYN windows are never scaled. `tcp.relative_seq` and `tcp.relative_ack` need an observed initial sequence number for the corresponding direction. `tcp.analysis.sack_gap`, `tcp.analysis.fast_retransmission` and `tcp.analysis.fully_retransmitted` expose selective acknowledgment and retransmission evidence. A gap need not imply network loss.

DNS timing matches the request direction, transaction ID, opcode and ordered questions (case-insensitive names, types and classes). A message without questions can match only another questionless message. Retries, missing timestamps and ambiguous or expired queries do not produce latency samples. In a packet with multiple messages, `dns_time` and the scalar DNS export columns use the first measured reply when available. `dns_messages` preserves the individual results.

TCP / DNS distinguishes pending requests, requests still unanswered after 30 seconds of observed capture time, and state evictions (32 pending questions per session, 32,768 total). Untimed requests can mark a retry ambiguous but cannot start a timer. No timeout is inferred just because a file ends. DNS details decode address, name, MX, SOA, SRV, TXT, OPT, CAA, TLSA and SVCB/HTTPS record data; malformed RDATA cannot borrow bytes from the next record.

Packet loss, missing directions, offload and mid-session captures affect these estimates. Session tracking and rankings are bounded; the dashboard is not a complete historical flow database.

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
sll.ifindex == 3 and vlan.id == 100 and vlan.id == 10
dns.rcode == 16 or dns.opcode == 5
frame.cap_len < 64 or malformed
iface == "eth0" and tcp.stream == 37
payload contains "GET "
```

Other fields include `host`, `src`, `dst`, `sport`, `dport`, `frame.number`, `tcp.seq`, `tcp.ack`, `tcp.window`, `tcp.len`, `tcp.analysis.duplicate_ack`, `tcp.analysis.out_of_order`, `tcp.analysis.zero_window`, `dns.id`, `dns.rcode`, `info` and `app`. Use explicit `ns`, `us`, `ms` or `s` for time comparisons. The stream number is the first observed packet number of that session.

`vlan.id` tests the whole tag stack. DNS fields test every decoded message; `!=` requires at least one value and no equal value. In deep mode, `ip.reassembled` and `tcp.reassembled` match the completing frame. `checksum.suspect` is a diagnostic, not proof of corruption: NIC offload can produce an apparent mismatch. Missing data is not a passing checksum.

`F` searches without changing the filter. Enter plain text, `hex:de ad be ef` for raw frame bytes, or `filter:tcp.flags.syn` for a predicate. A raw search can be cancelled even within a large frame; it never joins separate packets. The search, stream and export commands wait for the initial index and current filter pass to finish. `Esc` cancels a running job. During a display filter rebuild, it restores the previous view without adding the cancelled expression to history.

Packet and stream text searches ignore ASCII case and preserve spaces, including leading and trailing spaces. Use `hex:` for exact byte matching. Stream matches stay in view when switching between ASCII and hex.

`frame.truncated` means fewer bytes were captured than the reported wire length, even in capture-only mode. `malformed` indicates a decoding error not explained by the capture cut. `analysis.warning` indicates an analysis limit or other analyzer warning. `problem` matches any reported dissection problem. These differ from `checksum.suspect` and from `PARTIAL` (a file read error).

## Columns, colors and profiles

Use `C` for a comma-separated list of column names, `R` for a `color:filter` rule and `P` to save a new JSON profile. Rules are tried in order, first match wins. `-` clears custom rules. A profile contains column order, colors, preview preference, active display filter and recent successful filters. It does not store packet data or automatically change capture settings.

```sh
pktbite -r trace.pcapng --time epoch --columns no:10,time:21,proto,src:48,dst:48,rtt,dns_time,info \
  --color-rule 'red:tcp.analysis.retransmission' --color-rule 'yellow:malformed'
pktbite --profile investigation.json -r trace.pcapng
```

Available columns: `no`, `time`, `iface`, `proto`, `len`, `src`, `dst`, `info`, `caplen`, `direction`, `sport`, `dport`, `stream`, `rtt`, `dns_time`, `vlan`, `flags`, `seq`, `ack`, `linktype`, `expert`. Narrow terminals hide lower-priority default columns. Custom columns are laid out in the requested order as space permits.

Use `name:width` (3–256 cells) to override a width. Clipped values end in `…`. Profiles save widths and `--time utc|epoch|relative`. Relative time starts at the first timestamped frame in capture order. Interactive input and recalled expressions must be single-line text of at most 4096 UTF-8 bytes. A rejected paste leaves the original draft intact.

## Recording and storage

- `-w` / `--write` records accepted live packets to a **new** file. Use `.pcapng` for multiple interfaces, interface names and direction metadata. Classic pcap represents only one interface/link type. Files are never opened for overwrite. Capture or recording failure is reported; a failed writer is not silently restarted.
- `--rotate-bytes` and `--rotate-seconds` apply to `--write`. The first limit reached starts the next file on a whole-packet boundary, using packet timestamps. `trace.pcapng` is followed by `trace.0002.pcapng`, `trace.0003.pcapng`, etc. A single large packet can exceed the size threshold. Rotation does not delete older recordings.
- With `-w`, recording precedes analysis. If the 32 MiB analysis queue fills, analysis catches up from flushed records in order, including across rotations. `K` shows the current lag and how many frames were deferred. Do not move, edit or delete the active recording or its rotated parts until analysis drains. A read failure stops capture with an error; the recorder still drains frames already acquired. A slow disk or a full capture queue can still cause driver drops.
- Accepted, flushed and synced counts are distinct: only synced packets have passed a file synchronization checkpoint. Stop drains acquired packets; clearing the live window does not truncate the file or reuse packet IDs.
- On external shutdown or terminal failure, `-w` prioritizes draining acquired packets to the recording over replaying an analysis backlog. Check the final analyzed count and reopen the recording for any missing analysis.
- When recording, a bounded 32 MiB emergency window retains references to the newest unconfirmed originals separately from the analysis queue. Recovery combines these with the live window without repeating overlapping frames. A storage failure during replay reports both failures and any unconfirmed frame ranges no longer available for recovery.
- The live window defaults to 10,000 packets (`--buffer-size`, maximum 1,000,000) with a 256 MiB budget for captured bytes, reassembled datagrams and variable analysis data. This is not a process memory limit. `--snaplen` defaults to 262,144 bytes and `--kernel-buffer` to 4 MiB per interface. `--promisc` is opt-in.
- By default, evictions spill to a private directory under the system temporary directory. `--spill-dir DIR` changes the parent; `--no-spill` disables this without disabling `--write`. Spill is rolling storage, **not a lossless archive**. It uses roughly 8 MiB segments, budgets up to 10% of the volume and prunes oldest segments under space pressure. The UI reports retained, pruned and discarded counts.
- `--spill-unsynced-only` requires `-w`. It skips duplicate spill writes for packets already synced to the recording at eviction. **Keep the recording and all rotations**: skipped packets are not in a spill backup. By default, spill is independent of recording.
- On exit, back up retained segments plus the live window into a new directory (`merged.pcapng`), save just the window to a new pcapng file, or explicitly discard it. A failed backup leaves the originals available for retry. On terminal loss, an interrupted worker or an external shutdown request, Pktbite attempts to save an unconfirmed window as `tail.pcapng` in private spill storage before printing exit statistics. Unix handles HUP, INT, TERM and QUIT. Windows console close is best effort within the OS deadline. Forced termination and power failure cannot guarantee recovery. `--no-spill` forbids automatic recovery; without an interactive save or complete `--write` recording those packets can be lost.
- Offline files are indexed in short steps, including large pcapng metadata blocks. Packet bytes are read on demand, and large indexes use temporary disk pages. The selected frame can remain in memory outside the normal preview cache. The live window limit does not discard earlier offline packets. Do not modify a capture while it is open. Input records above 16 MiB are rejected.
- If a malformed or truncated record follows valid packets, the viewer displays `PARTIAL` and the read error. Use `e` to save matching packets from the intact prefix to a **new** file. No attempt is made to guess where the next valid record begins. A bad first packet or a changed source still fails, and batch `--export` never publishes a partial result. Pcapng round trips retain interface snapshot lengths and the implicit interface of untimed simple packets.
- JSON is an array and CSV includes a header. Both include analysis fields rather than raw payload, including `vlan_stack`, `interface_index`, `dns_messages`, checksum status and reassembly origin frame numbers. The DNS list is JSON-encoded in CSV. Store `timestamp_ns` in a 64-bit integer; untimed records use JSON null or an empty CSV field. Classic pcap cannot preserve a missing timestamp; use pcapng. Raw capture exports contain only selected wire frames, not synthesized packets or automatically added dependencies.

### Recover after an interruption

```sh
pktbite --list-recovery                  # system temporary directory
pktbite --list-recovery /my/spill-dir    # parent previously given to --spill-dir
pktbite --recover /my/spill-dir/.pktbite-spill-ABC123 --export recovered.pcapng
```

Discovery shows retained parts and bytes without opening a capture device. An active session is locked; for legacy entries without a lock, stop the old process first. Recover to a **new** `.pcapng` outside the spill directory. Original files are not removed. Numbered segments are joined in recording order, then `tail.pcapng`. A standalone `rescue.pcapng` supersedes the segments. Missing intermediate segments or an ambiguous overlap require inspecting files separately with `-r`.

Recovery includes only the retained data, not pruned packets, other recordings, or a window lost before it was saved. A damaged record normally prevents publication. Add `--recover-prefix` to keep complete packets up to the **first** damaged record; the result is reported as `PARTIAL` and later parts are not appended. Source changes and output errors still abort.

## Protocol coverage and limits

Pktbite understands Ethernet, stacked VLAN tags, Linux cooked v1/v2, loopback and raw IP, ARP, IPv4, IPv6 extension headers, TCP options, UDP, ICMP and ICMPv6. On-demand dissection includes length checks and checksum diagnostics where enough data is available. Unknown link types remain inspectable as raw bytes.

IEEE 802.3 length bounds separate LLC/SNAP data from padding. Sessions distinguish the capture interface, cooked interface index and ordered VLAN stack. Application dissection includes DNS, mDNS, LLMNR, DHCP/DHCPv6 and NTP. DNS supports multiple length-prefixed TCP messages, extended EDNS response codes and UPDATE sections. Pktbite also recognizes selected TLS handshakes and SNI, HTTP/1 request or response lines, the HTTP/2 connection preface, QUIC long headers, SSH identification, MQTT and RDP headers.

Deep mode can complete IPv4 and IPv6 datagrams, length-prefixed TCP DNS/LLMNR, TLS records and handshakes, and HTTP/1 start lines across frames. It tracks up to 128 fragment sets (256 pieces each) and 128 TCP directions (64 KiB of queued out-of-order bytes per direction). Missing data, overlaps, mid-session starts and state eviction can prevent decoding. These are bounded dissectors, not traffic decryption or complete application transcripts.

A completed datagram contributes all of its observed fragment frames and wire lengths to conversation and session totals, with one transport observation. A later incomplete message does not change the reported origin of a completed message. A DNS-over-TCP analysis limit keeps the first 256 decoded messages and reports the limit. Encrypted TLS handshake records remain opaque in packet details.

A completed datagram lists its contributing frame numbers (`ip_fragment_frames`, a JSON array in JSON or CSV). Conversation focus includes retained contributors, still subject to the display filter and marks. Individual IP filters and capture exports do not invent transport fields on earlier fragments. Reassembly tracks up to 512 wire frames per set including duplicates.

## Local analysis consumers

The Rust library offers `extension::channel` with opt-in packet metadata, session activity, protocol results, expert findings and aggregate statistics. Supply the publisher to `Analyzer::with_events`, `Offline::open_with_events` or `Session::start_with_events`.

- Events and statistics carry `EVENT_VERSION` and a clear generation. Enable `Interests::resets` and use `Subscription::try_reset()` to receive the latest clear boundary, independent of queue pressure. Multiple clears can coalesce. Events already queued keep their original generation.
- `Subscription::dropped()` counts missed subscribed events, **not** captured packet loss. `Event::missed_before` reports the count and bounding frame IDs of a gap; `Subscription::trailing_loss()` reports an outstanding gap at disconnect. With statistics enabled, `statistics()` retains the final aggregate even if the event queue was full. Offline feeds end when indexing ends, not when the file view closes.
- In event version 2, packet gaps are scoped to a single generation. `try_generation_loss()` yields totals for ended generations with losses; these are not additional drops. A separate queue holds up to 64 unread summaries; `lost_generation_summaries()` counts summaries that could not be queued. `end_reason()` distinguishes completion, a recoverable partial capture, cancellation and failure. `Session::finish()` returns terminal status, any spill store, the rescue tail and any unprotected recording ID ranges together.
- Metadata excludes addresses, ports, VLANs and interface names and indices unless both `metadata` and `identifiers` are explicitly enabled. Only request identifiers with the operator's consent. Raw bytes never enter the feed. Hand off an exact wire range separately with `SelectedBytes::new` or `Detail::selected_bytes`. Pktbite does not invoke AI services or send data to a remote analyzer.

## License

---

Contributions and issue reports welcome once the project is published.
This project is build by AI. but It’s quite useful, so I’m releasing it for others to use.
