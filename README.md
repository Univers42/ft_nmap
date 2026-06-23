# ft_nmap

A multithreaded TCP/UDP port scanner — a focused re-code of part of `nmap`,
built on **libpcap** (capture) and **pthread** (parallel probing).

## Build

```sh
make            # needs libpcap-dev and pthread (present on the grading VM)
```

The Makefile keeps the usual rules (`all`, `clean`, `fclean`, `re`) and relinks
only when needed. If you build on a host without `libpcap-dev` installed, point
it at a libpcap you do have:

```sh
make PCAP="/lib/x86_64-linux-gnu/libpcap.so.0.8" PCAP_INC="-I/path/to/pcap/headers"
```

## Usage

Raw sockets and packet capture require privileges:

```sh
sudo ./ft_nmap --ip 127.0.0.1 --speedup 70 --ports 70-90 --scan SYN
sudo ./ft_nmap --file hosts.txt --ports 1-1024
```

| Option       | Meaning                                                        |
|--------------|---------------------------------------------------------------|
| `--help`     | Print the help screen and exit                                |
| `--ports`    | Ports to scan: `1-1024`, `22,80,443`, `1,5-15` (max 1024)     |
| `--ip`       | A single IPv4 address or hostname (may repeat)                |
| `--file`     | File of addresses/hostnames, one per line (`#` comments, blanks ignored) |
| `--speedup`  | Number of sender threads, `0`–`250` (default `0` = single)    |
| `--scan`     | `SYN` `NULL` `ACK` `FIN` `XMAS` `UDP` (may repeat; default: all) |
| `--source`   | *(bonus)* spoof / hide the source IPv4 address                |

Defaults match the subject: no `--scan` → all six scans; no `--ports` → `1-1024`.

## How it works

Per target the engine:

1. Resolves the host and picks the outbound source address.
2. Starts one **sniffer thread** (`pcap`) with a BPF filter (`src host TARGET or icmp`).
3. Fans the `scan × port` probe matrix across the **`--speedup` sender threads**,
   crafting each IP+TCP/UDP packet by hand on an `IP_HDRINCL` raw socket.
4. Encodes the scan type in the probe's **source port** (`SRC_PORT_BASE + scan_id`)
   so every reply — TCP, UDP, or the quoted packet inside an ICMP error — maps
   back to the exact `(port, scan)` it answers. This is what lets all scan types
   run **simultaneously**.
5. After a short grace window, classifies each `(port, scan)` and prints a clean,
   sectioned report with the scan duration.

### Classification (nmap semantics)

| Scan         | SYN/ACK | RST       | ICMP unreach | no reply        |
|--------------|---------|-----------|--------------|-----------------|
| SYN          | Open    | Closed    | Filtered     | Filtered        |
| NULL/FIN/XMAS| –       | Closed    | Filtered     | Open\|Filtered  |
| ACK          | –       | Unfiltered| Filtered     | Filtered        |
| UDP          | –       | –         | Closed*/Filtered | Open\|Filtered |

\* ICMP port-unreachable (type 3 code 3) ⇒ Closed; other unreachables ⇒ Filtered.

## Testing

A root-free unit suite covers the parts that don't need a live network —
Internet checksums, packet crafting (headers, ports, flags) and the full
classification truth table:

```sh
make test
```

The argument and file parsing paths are leak-checked with valgrind. Live scans
are exercised on the VM (they need `CAP_NET_RAW`).

## Layout

```
include/ft_nmap.h   config/runtime structs, wire headers, prototypes
src/main.c          entry; parse → scan
src/args.c          option parsing + --help
src/ports.c         port list/range parsing (max 1024)
src/targets.c       --ip / --file target collection
src/net.c           resolve, source-address pick, checksum, raw socket
src/packet.c        IP/TCP/UDP probe crafting
src/capture.c       sniffer thread + reply parsing → result table
src/scan.c          per-target orchestration + thread pool
src/service.c       getservbyport service names
src/output.c        config banner, classification, sectioned report
tests/unit_core.c   root-free verification
```
