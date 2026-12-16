package dhcp

import (
    "fmt"
    "net/netip"
    "sort"
    "time"

    "lanwarden/internal/detect"
)

// Offer is a DHCP OFFER or ACK seen on the wire.
type Offer struct {
    Time      time.Time
    ServerIP  netip.Addr
    ServerMAC string // Ethernet source of the reply
    Routers   []netip.Addr
    DNS       []netip.Addr
}

// key identifies a server by IP and MAC together, an attacker real server's IP with different MAC counts as new
func (o Offer) key() string { return o.ServerIP.String() + "@" + o.ServerMAC }

type Config struct {
    Gateway    netip.Addr          // optional: offers must hand out this router
    TrustedDNS map[netip.Addr]bool // optional: DNS servers DHCP may hand out
    Cooldown   time.Duration
}

func DefaultConfig() Config {
    return Config{TrustedDNS: map[netip.Addr]bool{}, Cooldown: time.Minute}
}

type Analyzer struct {
    cfg      Config
    learning bool
    servers  map[string]bool // trusted server keys
    cool     detect.Cooldown
}

func NewAnalyzer(cfg Config) *Analyzer {
    return &Analyzer{
        cfg:     cfg,
        servers: map[string]bool{},
        cool:    detect.Cooldown{Every: cfg.Cooldown},
    }
}

func (a *Analyzer) SetLearning(on bool) { a.learning = on }

// Trust marks server keys as known-good (loaded from the baseline file).
func (a *Analyzer) Trust(keys []string) {
    for _, k := range keys {
        a.servers[k] = true
    }
}

// Servers returns the trusted servers in a stable order.
func (a *Analyzer) Servers() []string {
    keys := make([]string, 0, len(a.servers))
    for k := range a.servers {
        keys = append(keys, k)
    }
    sort.Strings(keys)
    return keys
}

func (a *Analyzer) Observe(o Offer) []detect.Alert {
    var alerts []detect.Alert
    k := o.key()

    // Rule 1: a server we have never trusted.
    if !a.servers[k] {
        if a.learning {
            a.servers[k] = true
        } else if a.cool.Allow("new-server|"+k, o.Time) {
            alerts = append(alerts, a.alert(o, "dhcp-new-server", detect.Critical,
                fmt.Sprintf("unexpected DHCP server %s answered (not in baseline)", k)))
        }
    }
    if a.learning {
        return alerts
    }

    // Rule 2: the offer points clients at the wrong gateway.
    if a.cfg.Gateway.IsValid() && len(o.Routers) > 0 && !contains(o.Routers, a.cfg.Gateway) {
        if a.cool.Allow("gateway|"+k, o.Time) {
            alerts = append(alerts, a.alert(o, "dhcp-wrong-gateway", detect.Critical,
                fmt.Sprintf("DHCP server %s hands out router %v, expected %s", k, o.Routers, a.cfg.Gateway)))
        }
    }

    // Rule 3: the offer hands out DNS servers you didn't list.
    if len(a.cfg.TrustedDNS) > 0 {
        for _, d := range o.DNS {
            if !a.cfg.TrustedDNS[d] && a.cool.Allow("dns|"+k+"|"+d.String(), o.Time) {
                alerts = append(alerts, a.alert(o, "dhcp-untrusted-dns", detect.Warn,
                    fmt.Sprintf("DHCP server %s hands out untrusted DNS server %s", k, d)))
            }
        }
    }
    return alerts
}

func (a *Analyzer) alert(o Offer, rule string, sev detect.Severity, msg string) detect.Alert {
    return detect.Alert{
        Time: o.Time, Detector: "dhcp", Severity: sev, Message: msg,
        Details: map[string]string{"rule": rule, "server": o.key()},
    }
}

func contains(list []netip.Addr, x netip.Addr) bool {
    for _, a := range list {
        if a == x {
            return true
        }
    }
    return false
}