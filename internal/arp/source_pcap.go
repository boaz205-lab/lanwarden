//go:build pcap

package arp

import (
    "context"
    "fmt"
    "net"
    "net/netip"
    "time"

    "github.com/google/gopacket"
    "github.com/google/gopacket/layers"
    "github.com/google/gopacket/pcap"
)

type PcapSource struct{ iface string }

func NewPcapSource(iface string) (Source, error) {
    if iface == "" {
        return nil, fmt.Errorf("-iface is required with -source pcap (list them with: lanwarden ifaces)")
    }
    return PcapSource{iface: iface}, nil
}

func ListInterfaces() error {
    devs, err := pcap.FindAllDevs()
    if err != nil {
        return err
    }
    for _, d := range devs {
        fmt.Println(d.Name, "-", d.Description)
    }
    return nil
}

func (s PcapSource) Run(ctx context.Context, out chan<- Observation) error {
    // snaplen 65535, promiscuous mode on, 1 second read timeout
    handle, err := pcap.OpenLive(s.iface, 65535, true, time.Second)
    if err != nil {
        return err
    }
    defer handle.Close()
    if err := handle.SetBPFFilter("arp"); err != nil { // kernel-side filter: only ARP reaches us
        return err
    }

    packets := gopacket.NewPacketSource(handle, handle.LinkType()).Packets()
    for {
        select {
        case <-ctx.Done():
            return nil
        case pkt, ok := <-packets:
            if !ok {
                return nil
            }
            o, ok := observationFrom(pkt)
            if !ok {
                continue
            }
            select {
            case out <- o:
            case <-ctx.Done():
                return nil
            }
        }
    }
}

// observationFrom turns an ARP packet into the sender's IP-to-MAC claim.
func observationFrom(pkt gopacket.Packet) (Observation, bool) {
    layer := pkt.Layer(layers.LayerTypeARP)
    if layer == nil {
        return Observation{}, false
    }
    a := layer.(*layers.ARP)
    ip, ok := netip.AddrFromSlice(a.SourceProtAddress)
    if !ok || ip.IsUnspecified() { // 0.0.0.0 is an address probe, not a claim
        return Observation{}, false
    }
    mac, err := NormalizeMAC(net.HardwareAddr(a.SourceHwAddress).String())
    if err != nil {
        return Observation{}, false
    }
    op := OpUnknown
    switch a.Operation {
    case layers.ARPRequest:
        op = OpRequest
    case layers.ARPReply:
        op = OpReply
    }
    return Observation{Time: time.Now(), IP: ip, MAC: mac, Op: op}, true
}