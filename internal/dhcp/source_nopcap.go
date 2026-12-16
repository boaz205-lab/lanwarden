//go:build !pcap

package dhcp

import (
    "errors"
    "time"
)

func NewPcapSource(iface string, probeEvery time.Duration, probeMAC string) (Source, error) {
    return nil, errors.New("the DHCP detector needs live capture; rebuild with: go build -tags pcap")
}