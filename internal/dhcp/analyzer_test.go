package dhcp

import (
    "net/netip"
    "testing"
    "time"

    "lanwarden/internal/detect"
)

const (
    realKey = "192.168.1.1@aa:aa:aa:aa:aa:01"
    realMAC = "aa:aa:aa:aa:aa:01"
)

func offer(ip, mac string, routers, dns []string) Offer {
    o := Offer{Time: time.Now(), ServerIP: netip.MustParseAddr(ip), ServerMAC: mac}
    for _, r := range routers {
        o.Routers = append(o.Routers, netip.MustParseAddr(r))
    }
    for _, d := range dns {
        o.DNS = append(o.DNS, netip.MustParseAddr(d))
    }
    return o
}

func TestLearnedServerIsTrustedAndNewOneAlerts(t *testing.T) {
    a := NewAnalyzer(DefaultConfig())
    a.SetLearning(true)
    a.Observe(offer("192.168.1.1", realMAC, nil, nil))
    a.SetLearning(false)

    if got := a.Observe(offer("192.168.1.1", realMAC, nil, nil)); len(got) != 0 {
        t.Fatalf("trusted server should not alert, got %d", len(got))
    }
    got := a.Observe(offer("192.168.1.99", "bb:bb:bb:bb:bb:02", nil, nil))
    if len(got) != 1 || got[0].Details["rule"] != "dhcp-new-server" || got[0].Severity != detect.Critical {
        t.Fatalf("want one critical dhcp-new-server alert, got %+v", got)
    }
}

func TestSameIPDifferentMACIsNewServer(t *testing.T) {
    a := NewAnalyzer(DefaultConfig())
    a.Trust([]string{realKey})
    got := a.Observe(offer("192.168.1.1", "bb:bb:bb:bb:bb:02", nil, nil))
    if len(got) != 1 || got[0].Details["rule"] != "dhcp-new-server" {
        t.Fatalf("want dhcp-new-server for a spoofed server IP, got %+v", got)
    }
}

func TestWrongGateway(t *testing.T) {
    cfg := DefaultConfig()
    cfg.Gateway = netip.MustParseAddr("192.168.1.1")
    a := NewAnalyzer(cfg)
    a.Trust([]string{realKey})
    got := a.Observe(offer("192.168.1.1", realMAC, []string{"192.168.1.66"}, nil))
    if len(got) != 1 || got[0].Details["rule"] != "dhcp-wrong-gateway" {
        t.Fatalf("want dhcp-wrong-gateway, got %+v", got)
    }
}

func TestUntrustedDNS(t *testing.T) {
    cfg := DefaultConfig()
    cfg.TrustedDNS[netip.MustParseAddr("192.168.1.1")] = true
    a := NewAnalyzer(cfg)
    a.Trust([]string{realKey})
    got := a.Observe(offer("192.168.1.1", realMAC, nil, []string{"192.168.1.1", "6.6.6.6"}))
    if len(got) != 1 || got[0].Details["rule"] != "dhcp-untrusted-dns" {
        t.Fatalf("want one dhcp-untrusted-dns alert, got %+v", got)
    }
}