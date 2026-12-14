# lanwarden

lanwarden monitors ARP address-to-MAC bindings and reports suspicious changes on
the local network. It can read the operating system's ARP table or capture ARP
packets from a network interface.

## Requirements

- Go 1.26.8 or later
- For live packet capture (`-source pcap`): libpcap-compatible development
  libraries on Linux/macOS, or Npcap and its SDK on Windows

## Build

Build the default version, which reads the operating system's ARP table:

```sh
go build -o lw .
```

Build with live packet capture support:

```sh
go build -tags pcap -o lw .
```

Live capture may require elevated privileges. Run tests with:

```sh
go test ./...
```

## Usage

```text
Usage: lw [options] [ifaces]
```

Show all flags and their defaults:

```sh
./lw -h
```

List interfaces (requires a build with the `pcap` tag):

```sh
./lw ifaces
```

Run using the OS ARP table (the default source, polled every five seconds):

```sh
./lw
```

Capture ARP packets on a specific interface:

```sh
./lw -source pcap -iface eth0
```

When starting without a populated baseline, lanwarden learns bindings for five
minutes by default, then saves them to `baseline.json`. Alerts are suppressed
during learning. Use `-baseline` to choose another file, `-learn` to change the
learning period, or `-relearn` to learn again even if a baseline already
exists. Use `-learn 0` to skip learning.

## Options

| Flag | Default | Description |
| --- | --- | --- |
| `-source` | `table` | ARP source: `table` or `pcap` |
| `-iface` | empty | Interface for `-source pcap` |
| `-interval` | `5s` | Poll interval for the table source |
| `-baseline` | `baseline.json` | File used to load and save trusted IP-to-MAC bindings |
| `-learn` | `5m` | Initial learning period; `0` disables learning |
| `-relearn` | `false` | Learn again even if a baseline exists |
| `-gateway` | empty | Gateway IP; a MAC change for it is critical |
| `-allow-multi` | empty | Comma-separated MAC addresses permitted to claim many IPs |
| `-alerts-file` | empty | Append alerts as JSON Lines to this file |
| `-webhook` | empty | POST alerts as JSON to this URL |
| `-ntfy` | empty | Post alert messages to this ntfy topic URL |
| `-min-severity` | `warn` | Minimum severity sent to webhook and ntfy: `info`, `warn`, or `critical` |

Alerts are always written to the application log. File output is optional.
Webhook and ntfy notifications are optional and filtered by `-min-severity`.

The detector reports changed IP-to-MAC bindings, changes to the configured
gateway binding, and MAC addresses claiming more IPs than the configured
threshold. ARP flood detection is available with live packet capture.

