package main

import (
    "context"
    "flag"
    "log"
    "net/netip"
    "os"
    "os/signal"
    "strings"
    "time"

    "lanwarden/internal/arp"
    "lanwarden/internal/detect"
)

func main() {
    source := flag.String("source", "table", "ARP source: table (pcap arrives in Section 6)")
    iface := flag.String("iface", "", "network interface for live capture")
    interval := flag.Duration("interval", 5*time.Second, "poll interval for -source table")
    baseline := flag.String("baseline", "baseline.json", "baseline file")
    learn := flag.Duration("learn", 5*time.Minute, "learning period when no baseline exists (0 skips learning)")
    relearn := flag.Bool("relearn", false, "learn again even if a baseline exists")
    gateway := flag.String("gateway", "", "gateway IP; changes to its MAC are critical")
    allowMulti := flag.String("allow-multi", "", "comma-separated MACs allowed to claim many IPs")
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
    det := &arp.Detector{Cfg: cfg, Source: src, BaselinePath: *baseline, Learn: *learn, Relearn: *relearn}

    ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
    defer stop()

    alerts := make(chan detect.Alert, 64)
    finished := make(chan struct{})
    go func() {
        defer close(finished)
        if err := det.Run(ctx, alerts); err != nil {
            log.Printf("detector %s stopped: %v", det.Name(), err)
        }
    }()

    for {
        select {
        case a := <-alerts:
            log.Printf("[%s] %s: %s", a.Severity, a.Detector, a.Message)
        case <-finished:
            log.Println("shutting down")
            return
        }
    }
}