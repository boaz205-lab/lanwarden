# lanwarden

---

[![Go](https://img.shields.io/badge/Go-1.26.8%2B-00ADD8?logo=go)](https://go.dev/)
[![License](https://img.shields.io/github/license/boaz205-lab/lanwarden)](LICENSE)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](#requirements)

---

## About Lanwarden

Lanwarden is a local-network monitoring tool that detects suspicious changes
to ARP address-to-MAC bindings. It can read the operating system's ARP table or
capture packets from a network interface. Optional DHCP and DNS checks help
identify rogue DHCP servers and suspicious DNS behavior.

Alerts are written to the application log and can also be saved to a JSON Lines
file or sent to a webhook or ntfy topic.

---

## Requirements

- Go 1.26.8 or later to build from source
- The default ARP-table source has no extra library requirements
- Live packet capture (`-source pcap`) requires libpcap development files on
  Linux/macOS, or Npcap and its SDK on Windows. Capturing packets may require
  elevated privileges.

---

## Setup

Clone the repository and build the command-line application:

```sh
git clone https://github.com/boaz205-lab/lanwarden.git
cd lanwarden
go build -o lw ./cmd/lw
```

On Windows, use an `.exe` output name:

```powershell
go build -o lw.exe ./cmd/lw
```

Run the test suite with:

```sh
go test ./...
```

---

### Optional: live packet capture

Install the packet-capture development dependency for your platform, then build
with the `pcap` tag:

```sh
# Linux (Debian/Ubuntu)
sudo apt install libpcap-dev

# macOS (Homebrew)
brew install libpcap

# Linux/macOS
go build -tags pcap -o lw ./cmd/lw
```

On Windows, install Npcap and its SDK, configure Go's cgo toolchain, then build
with `go build -tags pcap -o lw.exe ./cmd/lw`.

The optional `install.sh` script builds and installs `lw` to
`/usr/local/bin` on Unix-like systems. It accepts `--pcap` to include live
capture support:

```sh
./install.sh
./install.sh --pcap
```

The script uses `sudo`; on Linux, its pcap installation also grants the binary
the capabilities needed for capture without running it as root.

---

## Examples

Run using the operating system's ARP table (the default source, polled every
five seconds):

```sh
./lw
```

On Windows:

```powershell
.\lw.exe
```

By default, lanwarden learns the current IP-to-MAC bindings for five minutes
and saves them to `baseline.json`. Alerts are suppressed while learning. Keep
lanwarden running on the network you want to monitor; subsequent runs load that
baseline and report changed bindings.

Start with a fresh learning period even if a baseline already exists:

```sh
./lw -relearn
```

Use an existing baseline without a learning period:

```sh
./lw -baseline ./known-devices.json -learn 0
```

For live packet capture, first list available interfaces, then select one:

```sh
./lw ifaces
./lw -source pcap -iface eth0
```

Set a gateway IP to make changes to its MAC address critical, and allow a
specific MAC address to claim multiple IPs:

```sh
./lw -gateway 192.168.1.1 -allow-multi 00:11:22:33:44:55
```

Append alerts to a JSON Lines file:

```sh
./lw -alerts-file ./alerts.jsonl
```

Send notifications to a webhook or an ntfy topic. Remote notifications default
to `warn` and above; use `-min-severity info` to send informational alerts too:

```sh
./lw -webhook https://example.com/lanwarden-alerts \
  -ntfy https://ntfy.sh/your-long-random-topic \
  -min-severity warn
```

In PowerShell, use:

```powershell
.\lw.exe -webhook https://example.com/lanwarden-alerts -ntfy https://ntfy.sh/your-long-random-topic -min-severity warn
```

### Configure ntfy notifications

1. Choose a unique, hard-to-guess topic name and subscribe to it in the ntfy
   mobile app. The topic URL is the notification destination:

   ```text
   https://ntfy.sh/your-long-random-topic
   ```

2. Configure lanwarden with either the `-ntfy` option or the `LW_NTFY`
   environment variable. For a one-off run:

   ```sh
   LW_NTFY=https://ntfy.sh/your-long-random-topic ./lw
   ```

   On PowerShell:

   ```powershell
   $env:LW_NTFY = "https://ntfy.sh/your-long-random-topic"
   .\lw.exe
   ```

3. For a systemd service that uses `EnvironmentFile=/etc/lanwarden/env`, add
   the topic URL to that file and restart the service:

   ```sh
   sudo install -d -m 0750 /etc/lanwarden
   sudoedit /etc/lanwarden/env
   ```

   Add this line, keeping any existing environment variables:

   ```ini
   LW_NTFY=https://ntfy.sh/your-long-random-topic
   ```

   Protect the file and restart lanwarden:

   ```sh
   sudo chmod 600 /etc/lanwarden/env
   sudo systemctl restart lw.service
   ```

4. To check that the topic reaches your phone, send a separate test message:

   ```sh
   curl -d "ntfy delivery test" https://ntfy.sh/your-long-random-topic
   ```

Lanwarden sends generated alerts at `warn` severity and above by default.
Set `-min-severity info` to include informational alerts. Critical alerts use
ntfy's urgent priority. Restarting lanwarden does not send a test alert; a
notification is sent when an enabled detector generates an alert.

On public ntfy servers, anyone who knows the topic URL may be able to publish
to or subscribe to that topic. Treat the URL like a secret and use a unique,
unguessable topic name. Lanwarden does not currently configure ntfy
authentication.

Alerts are always written to the application log; the file and remote
notification destinations are optional.

Use `-h` to show all options and defaults:

```sh
./lw -h
```

---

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

The detector reports changed IP-to-MAC bindings, changes to the configured
gateway binding, and MAC addresses claiming more IPs than the configured
threshold. ARP flood detection is available with live packet capture.
