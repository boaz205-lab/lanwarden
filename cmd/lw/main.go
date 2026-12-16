package main

import (
    "context"
    "flag"
    "fmt"
    "log"
    "net"
    "net/http"
    "net/netip"
    "os"
    "os/signal"
    "strings"
    "sync"
    "time"

    "lanwarden/internal/alert"
    "lanwarden/internal/arp"
    "lanwarden/internal/detect"
    "lanwarden/internal/dhcp"
    "lanwarden/internal/dnscheck"
)

// listFlag lets a flag be given several times.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ", ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// parseAddrList turns "ip,ip" into addresses. Empty input gives none.
func parseAddrList(s string) ([]netip.Addr, error) {
    var out []netip.Addr
    for _, p := range strings.Split(s, ",") {
        p = strings.TrimSpace(p)
        if p == "" {
            continue
        }
        a, err := netip.ParseAddr(p)
        if err != nil {
            return nil, err
        }
        out = append(out, a.Unmap())
    }
    return out, nil
}

// parseCanary turns "name=ip[,ip]" into a domain and its expected addresses.
func parseCanary(s string) (string, []netip.Addr, error) {
    name, ips, ok := strings.Cut(s, "=")
    if !ok || name == "" {
        return "", nil, fmt.Errorf("want name=ip[,ip], got %q", s)
    }
    addrs, err := parseAddrList(ips)
    if err != nil || len(addrs) == 0 {
        return "", nil, fmt.Errorf("bad addresses in %q", s)
    }
    return name, addrs, nil
}

func main() {
    // general
    iface := flag.String("iface", "", "network interface for live capture (ARP pcap source and DHCP)")
    learn := flag.Duration("learn", 5*time.Minute, "learning period when no baseline exists (0 skips learning)")
    relearn := flag.Bool("relearn", false, "learn again even if a baseline exists")
    gateway := flag.String("gateway", "", "gateway IP; wrong MAC or wrong DHCP router becomes critical")

    // ARP
    arpOn := flag.Bool("arp", true, "enable the ARP detector")
    source := flag.String("source", "table", "ARP source: table or pcap")
    interval := flag.Duration("interval", 5*time.Second, "poll interval for -source table")
    baseline := flag.String("baseline", "baseline.json", "ARP baseline file")
    allowMulti := flag.String("allow-multi", "", "comma-separated MACs allowed to claim many IPs")

    // DHCP
    dhcpOn := flag.Bool("dhcp", false, "enable the rogue DHCP detector (needs a -tags pcap build)")
    dhcpBaseline := flag.String("dhcp-baseline", "dhcp-baseline.json", "DHCP baseline file")
    dhcpDNS := flag.String("dhcp-trusted-dns", "", "comma-separated DNS servers DHCP may hand out")
    probeEvery := flag.Duration("probe-every", 5*time.Minute, "how often to send a DHCP discover probe (0 = listen only)")
    probeMAC := flag.String("probe-mac", "", "MAC for the probe if it can't be detected (needed on Windows)")

    // DNS
    dnsOn := flag.Bool("dns", false, "enable the DNS checks")
    var canaries listFlag
    flag.Var(&canaries, "dns-canary", "name=ip[,ip]: a domain you control and its address(es); repeatable")
    dnsResolver := flag.String("dns-resolver", "", "test this resolver (host:port) instead of the system one")
    dnsInterval := flag.Duration("dns-interval", 5*time.Minute, "time between DNS checks")
    dnsProbe := flag.String("dns-probe", "192.0.2.53:53", "address that should never answer DNS; empty disables the interception check")

    // alerts (secrets can come from the environment so they stay out of the process list)
    alertsFile := flag.String("alerts-file", "", "append alerts as JSON lines to this file")
    webhook := flag.String("webhook", os.Getenv("LW_WEBHOOK"), "POST alerts as JSON to this URL (env LW_WEBHOOK)")
    ntfy := flag.String("ntfy", os.Getenv("LW_NTFY"), "ntfy topic URL (env LW_NTFY)")
    minSev := flag.String("min-severity", "warn", "minimum severity for webhook and ntfy: info, warn or critical")
    flag.Parse()

    if flag.Arg(0) == "ifaces" {
        if err := arp.ListInterfaces(); err != nil {
            log.Fatal(err)
        }
        return
    }

    var gw netip.Addr
    if *gateway != "" {
        a, err := netip.ParseAddr(*gateway)
        if err != nil {
            log.Fatalf("bad -gateway: %v", err)
        }
        gw = a.Unmap()
    }

    var detectors []detect.Detector

    if *arpOn {
        cfg := arp.DefaultConfig()
        cfg.Gateway = gw
        for _, m := range strings.Split(*allowMulti, ",") {
            if m = strings.TrimSpace(m); m != "" {
                mac, err := arp.NormalizeMAC(m)
                if err != nil {
                    log.Fatalf("bad -allow-multi: %v", err)
                }
                cfg.AllowMulti[mac] = true
            }
        }
        src, err := newSource(*source, *iface, *interval)
        if err != nil {
            log.Fatal(err)
        }
        detectors = append(detectors, &arp.Detector{
            Cfg: cfg, Source: src, BaselinePath: *baseline, Learn: *learn, Relearn: *relearn,
        })
    }

    if *dhcpOn {
        src, err := dhcp.NewPcapSource(*iface, *probeEvery, *probeMAC)
        if err != nil {
            log.Fatal(err)
        }
        dcfg := dhcp.DefaultConfig()
        dcfg.Gateway = gw
        trusted, err := parseAddrList(*dhcpDNS)
        if err != nil {
            log.Fatalf("bad -dhcp-trusted-dns: %v", err)
        }
        for _, a := range trusted {
            dcfg.TrustedDNS[a] = true
        }
        detectors = append(detectors, &dhcp.Detector{
            Cfg: dcfg, Source: src, StatePath: *dhcpBaseline, Learn: *learn, Relearn: *relearn,
        })
    }

    if *dnsOn {
        dcfg := dnscheck.DefaultConfig()
        dcfg.Interval = *dnsInterval
        for _, c := range canaries {
            name, addrs, err := parseCanary(c)
            if err != nil {
                log.Fatalf("bad -dns-canary: %v", err)
            }
            dcfg.Canaries[name] = addrs
        }
        if len(dcfg.Canaries) == 0 {
            log.Println("dns: no -dns-canary given; only the NXDOMAIN and interception checks will run")
        }
        var resolver dnscheck.Lookuper = net.DefaultResolver
        if *dnsResolver != "" {
            resolver = dnscheck.ResolverFor(*dnsResolver, dcfg.Timeout)
        }
        var probe dnscheck.Lookuper
        if *dnsProbe != "" {
            probe = dnscheck.ResolverFor(*dnsProbe, dcfg.Timeout)
        }
        detectors = append(detectors, dnscheck.New(dcfg, resolver, probe))
    }

    if len(detectors) == 0 {
        log.Fatal("nothing to run: enable at least one of -arp, -dhcp, -dns")
    }

    host, err := os.Hostname()
    if err != nil {
        log.Fatalf("get hostname: %v", err)
    }

    // sinks: always log; optionally a file; optionally remote ones above a severity
    client := &http.Client{Timeout: 10 * time.Second}
    remote := alert.Multi{}
    if *webhook != "" {
        remote = append(remote, alert.WebhookSink{URL: *webhook, Client: client})
    }
    if *ntfy != "" {
        remote = append(remote, alert.NtfySink{URL: *ntfy, Client: client})
    }
    sink := alert.Multi{alert.LogSink{}}
    if *alertsFile != "" {
        sink = append(sink, &alert.JSONLSink{Path: *alertsFile})
    }
    if len(remote) > 0 {
        sink = append(sink, alert.MinSeverity{Min: detect.Severity(*minSev), Next: remote})
    }

    ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
    defer stop()

    alerts := make(chan detect.Alert, 64)
    var wg sync.WaitGroup
    for _, d := range detectors {
        wg.Add(1)
        go func(d detect.Detector) {
            defer wg.Done()
            if err := d.Run(ctx, alerts); err != nil {
                log.Printf("detector %s stopped: %v", d.Name(), err)
            }
        }(d)
    }
    finished := make(chan struct{})
    go func() {
        wg.Wait()
        close(finished)
    }()

    for {
        select {
        case a := <-alerts:
            a.Host = host
            sink.Send(a)
        case <-finished:
            log.Println("shutting down")
            return
        }
    }
}