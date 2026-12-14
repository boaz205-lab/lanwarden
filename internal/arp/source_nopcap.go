//go:build !pcap

package arp

import "errors"

var errNoPcap = errors.New("built without live capture; rebuild with: go build -tags pcap")

func NewPcapSource(iface string) (Source, error) { return nil, errNoPcap }
func ListInterfaces() error { return errNoPcap }