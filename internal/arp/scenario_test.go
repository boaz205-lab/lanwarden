package arp

import (
    "net/netip"
    "testing"
    "time"

    "lanwarden/internal/detect"
)

func TestSpoofScenario(t *testing.T) {
    cfg := DefaultConfig()
    cfg.Gateway = netip.MustParseAddr("192.168.1.1")
    a := NewAnalyzer(cfg)
    t0 := time.Now()
    steps := []struct {
        at   time.Duration
        ip   string
        mac  string
        want int // alerts expected
    }{
        {0, "192.168.1.1", macA, 0},                // gateway learned
        {1 * time.Second, "192.168.1.20", macB, 0}, // a host learned
        {2 * time.Second, "192.168.1.1", macB, 1},  // that host claims the gateway IP
        {3 * time.Second, "192.168.1.1", macB, 0},  // repeat is held back by the cooldown
        {4 * time.Second, "192.168.1.1", macA, 0},  // the real gateway speaks again
    }
    for i, s := range steps {
        got := a.Observe(obs(t0.Add(s.at), s.ip, s.mac, OpReply))
        if len(got) != s.want {
            t.Fatalf("step %d: got %d alerts, want %d", i, len(got), s.want)
        }
    }
}

func TestFloodAlerts(t *testing.T) {
    cfg := DefaultConfig()
    cfg.FloodLimit = 5
    a := NewAnalyzer(cfg)
    now := time.Now()
    var got []detect.Alert
    for i := 0; i < 10; i++ {
        at := now.Add(time.Duration(i) * 100 * time.Millisecond)
        got = append(got, a.Observe(obs(at, "192.168.1.30", macA, OpRequest))...)
    }
    if len(got) != 1 || got[0].Details["rule"] != "arp-flood" {
        t.Fatalf("want one arp-flood alert, got %+v", got)
    }
}