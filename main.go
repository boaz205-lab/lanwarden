package main

import (
    "context"
    "flag"
    "fmt"
    "log"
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
)

func main() {
    source := flag.String("source", "table", "ARP source: table or pcap")
    iface := flag.String("iface", "", "network interface for -source pcap")
    interval := flag.Duration("interval", 5*time.Second, "poll interval for -source table")
    baseline := flag.String("baseline", "baseline.json", "baseline file")
    learn := flag.Duration("learn", 5*time.Minute, "learning period when no baseline exists (0 skips learning)")
    relearn := flag.Bool("relearn", false, "learn again even if a baseline exists")
    gateway := flag.String("gateway", "", "gateway IP; changes to its MAC are critical")
    allowMulti := flag.String("allow-multi", "", "comma-separated MACs allowed to claim many IPs")
    alertsFile := flag.String("alerts-file", "", "append alerts as JSON lines to this file")
    webhook := flag.String("webhook", "", "POST alerts as JSON to this URL")
    ntfy := flag.String("ntfy", "", "ntfy topic URL, e.g. https://ntfy.sh/your-long-random-topic")
    minSev := flag.String("min-severity", "warn", "minimum severity for webhook and ntfy: info, warn or critical")
    flag.Usage = func() {
        fmt.Fprintln(flag.CommandLine.Output(), "Usage: lw [options] [ifaces]")
        flag.PrintDefaults()
    }
    flag.Parse()

    if flag.Arg(0) == "ifaces" {
        if err := arp.ListInterfaces(); err != nil {
            log.Fatal(err)
        }
        return
    }

    cfg := arp.DefaultConfig()
    if *gateway != "" {
        ip, err := netip.ParseAddr(*gateway)
        if err != nil {
            log.Fatalf("bad -gateway: %v", err)
        }
        cfg.Gateway = ip
    }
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
    detectors := []detect.Detector{
        &arp.Detector{Cfg: cfg, Source: src, BaselinePath: *baseline, Learn: *learn, Relearn: *relearn},
    }

    // Sinks: always log; optionally a file; optionally remote ones above a severity.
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
            sink.Send(a)
        case <-finished:
            log.Println("shutting down")
            return
        }
    }
}