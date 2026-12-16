package dnscheck

import (
    "context"
    "errors"
    "fmt"
    "log"
    "math/rand"
    "net"
    "net/netip"
    "time"

    "lanwarden/internal/detect"
)

// Lookuper is all the checks need. *net.Resolver satisfies it, and tests can fake it.
type Lookuper interface {
    LookupHost(ctx context.Context, host string) ([]string, error)
}

type Config struct {
    Canaries map[string][]netip.Addr // name you control -> the only addresses it may resolve to
    Interval time.Duration
    Timeout  time.Duration
    Cooldown time.Duration
}

func DefaultConfig() Config {
    return Config{
        Canaries: map[string][]netip.Addr{},
        Interval: 5 * time.Minute,
        Timeout:  3 * time.Second,
        Cooldown: 30 * time.Minute,
    }
}

type Detector struct {
    Cfg      Config
    Resolver Lookuper // what your applications use
    Probe    Lookuper // aimed at an address that should never answer DNS; nil disables
    cool     detect.Cooldown
}

func New(cfg Config, resolver, probe Lookuper) *Detector {
    return &Detector{Cfg: cfg, Resolver: resolver, Probe: probe, cool: detect.Cooldown{Every: cfg.Cooldown}}
}

func (d *Detector) Name() string { return "dns" }

func (d *Detector) Run(ctx context.Context, out chan<- detect.Alert) error {
    t := time.NewTicker(d.Cfg.Interval)
    defer t.Stop()
    for {
        for _, a := range d.checkOnce(ctx) {
            select {
            case out <- a:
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

// checkOnce runs every check once and returns the alerts that should fire.
func (d *Detector) checkOnce(ctx context.Context) []detect.Alert {
    var alerts []detect.Alert
    now := time.Now()
    add := func(rule string, sev detect.Severity, key, msg string) {
        if d.cool.Allow(rule+"|"+key, now) {
            alerts = append(alerts, detect.Alert{
                Time: now, Detector: "dns", Severity: sev, Message: msg,
                Details: map[string]string{"rule": rule, "name": key},
            })
        }
    }

    // 1. Canaries: names you control, with answers you know.
    for name, want := range d.Cfg.Canaries {
        got, err := d.lookup(ctx, d.Resolver, name)
        if err != nil {
            log.Printf("dns: canary %s: %v", name, err) // offline or flaky: not an attack signal
            continue
        }
        if bad := unexpected(got, want); len(bad) > 0 {
            add("dns-canary-mismatch", detect.Critical, name,
                fmt.Sprintf("%s resolved to %v, expected %v", name, bad, want))
        }
    }

    // 2. NXDOMAIN hijacking: a name that cannot exist must not resolve.
    ghost := fmt.Sprintf("lw-%x.invalid", rand.Uint64())
    if got, err := d.lookup(ctx, d.Resolver, ghost); err == nil && len(got) > 0 {
        add("dns-nxdomain-hijack", detect.Warn, "resolver",
            fmt.Sprintf("resolver returned %v for %s, which cannot exist", got, ghost))
    }

    // 3. Interception: nothing at the probe address should answer DNS.
    if d.Probe != nil {
        _, err := d.lookup(ctx, d.Probe, "example.com")
        if answered(err) {
            add("dns-intercept", detect.Warn, "probe",
                "a DNS query to an address that should not answer DNS got a reply: traffic is being intercepted")
        }
    }
    return alerts
}

func (d *Detector) lookup(ctx context.Context, l Lookuper, name string) ([]string, error) {
    ctx, cancel := context.WithTimeout(ctx, d.Cfg.Timeout)
    defer cancel()
    return l.LookupHost(ctx, name)
}

// unexpected returns the answers that are not in the allowed list.
func unexpected(got []string, want []netip.Addr) []string {
    allowed := map[netip.Addr]bool{}
    for _, w := range want {
        allowed[w] = true
    }
    var bad []string
    for _, s := range got {
        a, err := netip.ParseAddr(s)
        if err != nil || !allowed[a.Unmap()] {
            bad = append(bad, s)
        }
    }
    return bad
}

// answered reports whether the lookup got a DNS reply of any kind.
// An answer or an NXDOMAIN both prove a server replied; a timeout or refusal does not.
func answered(err error) bool {
    if err == nil {
        return true
    }
    var de *net.DNSError
    return errors.As(err, &de) && de.IsNotFound
}

// ResolverFor returns a resolver that sends every query to addr (host:port),
// ignoring the system's DNS configuration.
func ResolverFor(addr string, timeout time.Duration) *net.Resolver {
    return &net.Resolver{
        PreferGo: true,
        Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
            d := net.Dialer{Timeout: timeout}
            return d.DialContext(ctx, "udp", addr)
        },
    }
}