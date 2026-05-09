# UARTrace

A lightweight raw socket packet sniffer for monitoring TCP/IP traffic between a Linux host and a Spartan 3 FPGA. The FPGA communicates over UART, which gets bridged to a TCP port using `socat` — UARTrace sits at the raw socket layer and captures that traffic.

Built as part of a larger FPGA project (QVision) where I needed something quick to debug UART frame timing and catch retransmissions without opening Wireshark every time.

## What it does

- Captures raw Ethernet frames via `AF_PACKET/SOCK_RAW`
- Parses Ethernet → IPv4 → TCP/UDP headers manually
- Optional IP filter: only show traffic to/from a specific endpoint
- Logs everything to `uartrace.log` with millisecond timestamps
- Detects TCP retransmissions by tracking sequence numbers per connection

## Build

```bash
make
# or
gcc -Wall -Wextra -O2 -std=c11 -o uartrace uartrace.c
```

Requires Linux and root (or `CAP_NET_RAW`):

```bash
sudo ./uartrace                          # capture all
sudo ./uartrace 192.168.1.10            # filter to FPGA IP
sudo ./uartrace 192.168.1.10 out.log    # filter + custom log file
```

## socat bridge setup

The FPGA talks over `/dev/ttyUSB0`. To make that traffic visible to the IP stack:

```bash
socat TCP-LISTEN:4444,reuseaddr,fork FILE:/dev/ttyUSB0,b115200,raw,echo=0
```

Then run UARTrace filtering to the relevant IP. From another terminal, `nc 127.0.0.1 4444` talks to the FPGA through the bridge.

**No hardware? Use a virtual serial port:**

```bash
socat PTY,link=/tmp/virt0,raw,echo=0 TCP-LISTEN:4444,reuseaddr
echo "hello" > /tmp/virt0
```

## Testing on loopback

```bash
# terminal 1
sudo ./uartrace 127.0.0.1 test.log

# terminal 2
nc -l 9999 &
echo "fpga test" | nc -w1 127.0.0.1 9999
```

Retransmissions print in red with a `RETX` prefix.

## How it works

```
recvfrom() loop
  └─ process_packet()
       ├─ eth_hdr_t  → skip non-IPv4
       ├─ ip_hdr_t   → apply IP filter
       ├─ tcp_hdr_t  → is_retransmission() → log
       └─ udp_hdr_t  → log
```

Retransmission table: fixed-size hash map (4096 slots, Knuth multiplicative hash, linear probing). No heap allocation.

## Notes

- macOS compiles but only captures TCP (no `AF_PACKET`). Run on Linux for full frame capture.
- `__attribute__((packed))` prevents the compiler from padding between header struct fields.
- The IPv4 `ihl` field is in 32-bit words, not bytes — multiplied by 4 before use.
- Default log file: `uartrace.log` in the current directory.

## Files

```
uartrace.c  - everything
Makefile    - build
```

## Requirements

- Linux (kernel ≥ 3.0), GCC
- `socat` (`apt install socat`)
- root or `CAP_NET_RAW`
