package main

import (
    "fmt"
    "time"

    "lanwarden/internal/arp"
)

func newSource(name, iface string, interval time.Duration) (arp.Source, error) {
    switch name {
    case "table":
        return arp.TableSource{Interval: interval}, nil
	case "pcap":
		return arp.NewPcapSource(iface)
	default:
        return nil, fmt.Errorf("unknown -source %q", name)
    }
}