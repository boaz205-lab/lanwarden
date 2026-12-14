package arp

import (
    "fmt"
    "net/netip"
    "time"

    "lanwarden/internal/detect"
)

type Config struct {
    Gateway      netip.Addr      // optional; changes to its MAC are critical
    MaxIPsPerMAC int             // one MAC claiming more IPs than this is suspicious
    AllowMulti   map[string]bool // MACs allowed to claim many IPs (routers, proxy ARP)
    FloodLimit   int             // ARP packets from one MAC per FloodWindow
    FloodWindow  time.Duration
    Cooldown     time.Duration // minimum time between repeats of the same alert
    ExpireAfter  time.Duration // an unseen binding older than this may be replaced silently
}

func DefaultConfig() Config {
    return Config{
        MaxIPsPerMAC: 4,
        AllowMulti:   map[string]bool{},
        FloodLimit:   100,
        FloodWindow:  10 * time.Second,
        Cooldown:     time.Minute,
        ExpireAfter:  24 * time.Hour,
    }
}

type entry struct {
    mac      string
    lastSeen time.Time
}

type floodWindow struct {
    start time.Time
    n     int
}

// Analyzer holds the trusted IP-to-MAC bindings and applies the rules.
// not safe for concurrent use: call it from one goroutine.
type Analyzer struct {
    cfg       Config
    learning  bool
    byIP      map[netip.Addr]*entry
    ipsByMAC  map[string]map[netip.Addr]bool
    floods    map[string]*floodWindow
    lastAlert map[string]time.Time
}

func NewAnalyzer(cfg Config) *Analyzer {
    return &Analyzer{
        cfg:       cfg,
        byIP:      map[netip.Addr]*entry{},
        ipsByMAC:  map[string]map[netip.Addr]bool{},
        floods:    map[string]*floodWindow{},
        lastAlert: map[string]time.Time{},
    }
}

// SetLearning turns the learning period on or off. While learning, nothing alerts.
func (a *Analyzer) SetLearning(on bool) { a.learning = on }

func (a *Analyzer) Observe(o Observation) []detect.Alert {
    var alerts []detect.Alert
    now := o.Time

    // Remember which IPs each MAC has claimed.
    claimed := a.ipsByMAC[o.MAC]
    if claimed == nil {
        claimed = map[netip.Addr]bool{}
        a.ipsByMAC[o.MAC] = claimed
    }
    claimed[o.IP] = true

	//Impliment rules:
    // Rule 1 and 2: has the IP to MAC binding changed?
    e := a.byIP[o.IP]
    switch {
    case e == nil:
        a.byIP[o.IP] = &entry{mac: o.MAC, lastSeen: now}
    case e.mac == o.MAC:
        e.lastSeen = now
    case a.learning || now.Sub(e.lastSeen) > a.cfg.ExpireAfter:
        e.mac, e.lastSeen = o.MAC, now // legitimate change or stale binding
    default:
        rule, sev := "mac-changed", detect.Warn
        if o.IP == a.cfg.Gateway {
            rule, sev = "gateway-mac-changed", detect.Critical
        }
        alerts = a.raise(alerts, now, rule, o.IP.String(), sev,
            fmt.Sprintf("%s changed from %s to %s", o.IP, e.mac, o.MAC),
            map[string]string{"ip": o.IP.String(), "old_mac": e.mac, "new_mac": o.MAC})
    }

    // Rule 3: one MAC claiming many IPs.
    if !a.learning && len(claimed) > a.cfg.MaxIPsPerMAC && !a.cfg.AllowMulti[o.MAC] {
        alerts = a.raise(alerts, now, "mac-many-ips", o.MAC, detect.Warn,
            fmt.Sprintf("%s is claiming %d IPs", o.MAC, len(claimed)),
            map[string]string{"mac": o.MAC})
    }

    // Rule 4: ARP flood (live capture only; table snapshots have no Op).
    if o.Op != OpUnknown {
        w := a.floods[o.MAC]
        if w == nil || now.Sub(w.start) > a.cfg.FloodWindow {
            w = &floodWindow{start: now}
            a.floods[o.MAC] = w
        }
        w.n++
        if w.n > a.cfg.FloodLimit && !a.learning {
            alerts = a.raise(alerts, now, "arp-flood", o.MAC, detect.Warn,
                fmt.Sprintf("%s sent %d ARP packets within %s", o.MAC, w.n, a.cfg.FloodWindow),
                map[string]string{"mac": o.MAC})
        }
    }
    return alerts
}

// append alert unless the same one fired within the cooldown.
func (a *Analyzer) raise(alerts []detect.Alert, now time.Time, rule, key string,
    sev detect.Severity, msg string, details map[string]string) []detect.Alert {
    id := rule + "|" + key
    if last, ok := a.lastAlert[id]; ok && now.Sub(last) < a.cfg.Cooldown {
        return alerts
    }
    a.lastAlert[id] = now
    details["rule"] = rule
    return append(alerts, detect.Alert{Time: now, Detector: "arp", Severity: sev, Message: msg, Details: details})
}