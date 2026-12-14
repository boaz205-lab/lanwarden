package arp

import (
    "context"
    "net/netip"
    "os"
    "os/exec"
    "regexp"
    "runtime"
    "strings"
    "time"
)

var (
    ipRe  = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
    macRe = regexp.MustCompile(`\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b`)
)

// ParseTable extracts IP/MAC pairs from the text of an OS ARP table.
// Incomplete, multicast and broadcast entries are skipped.
func ParseTable(text string, now time.Time) []Observation {
    var out []Observation
    for _, line := range strings.Split(text, "\n") {
        ipm := ipRe.FindStringSubmatch(line)
        macm := macRe.FindStringSubmatch(line)
        if ipm == nil || macm == nil {
            continue
        }
        ip, err := netip.ParseAddr(ipm[1])
        if err != nil || ip.IsMulticast() {
            continue
        }
        mac, err := NormalizeMAC(macm[1])
        if err != nil || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
            continue
        }
        out = append(out, Observation{Time: now, IP: ip, MAC: mac, Op: OpUnknown})
    }
    return out
}

// ReadTable returns the OS's current ARP table as text.
func ReadTable() (string, error) {
    switch runtime.GOOS {
    case "linux":
        b, err := os.ReadFile("/proc/net/arp")
        return string(b), err
    case "windows":
        b, err := exec.Command("arp", "-a").Output()
        return string(b), err
    default: // macOS and the BSDs
        b, err := exec.Command("arp", "-an").Output()
        return string(b), err
    }
}

// TableSource polls the OS ARP table.
type TableSource struct{ Interval time.Duration }

func (s TableSource) Run(ctx context.Context, out chan<- Observation) error {
    t := time.NewTicker(s.Interval)
    defer t.Stop()
    for {
        text, err := ReadTable()
        if err != nil {
            return err
        }
        for _, o := range ParseTable(text, time.Now()) {
            select {
            case out <- o:
            case <-ctx.Done():
                return nil
            }
        }
        select {
        case <-ctx.Done():
            return nil
        case <-t.C:
        }
    }
}