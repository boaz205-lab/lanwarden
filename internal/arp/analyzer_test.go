package arp

import (
    "fmt"
    "net/netip"
    "testing"
    "time"

    "lanwarden/internal/detect"
)

const (
    macA = "aa:aa:aa:aa:aa:01"
    macB = "bb:bb:bb:bb:bb:02"
)

func obs(t time.Time, ip, mac string, op Op) Observation {
    return Observation{Time: t, IP: netip.MustParseAddr(ip), MAC: mac, Op: op}
}

func TestMACChangeAlerts(t *testing.T) {
    a := NewAnalyzer(DefaultConfig())
    now := time.Now()
    if got := a.Observe(obs(now, "192.168.1.20", macA, OpReply)); len(got) != 0 {
        t.Fatalf("first sighting should not alert, got %d", len(got))
    }
    got := a.Observe(obs(now.Add(time.Second), "192.168.1.20", macB, OpReply))
    if len(got) != 1 || got[0].Details["rule"] != "mac-changed" {
        t.Fatalf("want one mac-changed alert, got %+v", got)
    }
}

func TestGatewayChangeIsCritical(t *testing.T) {
    cfg := DefaultConfig()
    cfg.Gateway = netip.MustParseAddr("192.168.1.1")
    a := NewAnalyzer(cfg)
    now := time.Now()
    a.Observe(obs(now, "192.168.1.1", macA, OpReply))
    got := a.Observe(obs(now.Add(time.Second), "192.168.1.1", macB, OpReply))
    if len(got) != 1 || got[0].Severity != detect.Critical {
        t.Fatalf("want one critical alert, got %+v", got)
    }
}

func TestCooldownSuppressesRepeats(t *testing.T) {
    a := NewAnalyzer(DefaultConfig())
    now := time.Now()
    a.Observe(obs(now, "192.168.1.20", macA, OpReply))
    first := a.Observe(obs(now.Add(1*time.Second), "192.168.1.20", macB, OpReply))
    again := a.Observe(obs(now.Add(2*time.Second), "192.168.1.20", macB, OpReply))
    later := a.Observe(obs(now.Add(2*time.Minute), "192.168.1.20", macB, OpReply))
    if len(first) != 1 || len(again) != 0 || len(later) != 1 {
        t.Fatalf("got %d/%d/%d alerts, want 1/0/1", len(first), len(again), len(later))
    }
}

func TestManyIPsAlerts(t *testing.T) {
    a := NewAnalyzer(DefaultConfig())
    now := time.Now()
    var got []detect.Alert
    for i := 1; i <= 5; i++ {
        got = append(got, a.Observe(obs(now, fmt.Sprintf("192.168.1.%d", i), macB, OpUnknown))...)
    }
    if len(got) != 1 || got[0].Details["rule"] != "mac-many-ips" {
        t.Fatalf("want one mac-many-ips alert, got %+v", got)
    }
}