//go:build pcap

package dhcp

import (
    "context"
    "fmt"
    "log"
    "math/rand"
    "net"
    "net/netip"
    "time"

    "github.com/google/gopacket"
    "github.com/google/gopacket/layers"
    "github.com/google/gopacket/pcap"
)

type PcapSource struct {
    Iface      string
    ProbeEvery time.Duration    // 0 means listen only
    ProbeMAC   net.HardwareAddr // optional; defaults to the interface's own MAC
}

func NewPcapSource(iface string, probeEvery time.Duration, probeMAC string) (Source, error) {
    if iface == "" {
        return nil, fmt.Errorf("-iface is required for the DHCP detector")
    }
    s := PcapSource{Iface: iface, ProbeEvery: probeEvery}
    if probeMAC != "" {
        mac, err := net.ParseMAC(probeMAC)
        if err != nil {
            return nil, err
        }
        s.ProbeMAC = mac
    }
    return s, nil
}

func (s PcapSource) Run(ctx context.Context, out chan<- Offer) error {
    handle, err := pcap.OpenLive(s.Iface, 65535, true, time.Second)
    if err != nil {
        return err
    }
    defer handle.Close()
    if err := handle.SetBPFFilter("udp and (port 67 or 68)"); err != nil {
        return err
    }

    mac := s.ProbeMAC
    if mac == nil {
        if ifi, err := net.InterfaceByName(s.Iface); err == nil {
            mac = ifi.HardwareAddr
        }
    }
    var probe <-chan time.Time // nil unless probing is enabled
    if s.ProbeEvery > 0 {
        if len(mac) == 6 {
            t := time.NewTicker(s.ProbeEvery)
            defer t.Stop()
            probe = t.C
            if err := sendDiscover(handle, mac); err != nil { // probe once right away
                log.Printf("dhcp: probe failed: %v", err)
            }
        } else {
            log.Println("dhcp: no MAC address for probing, listening only (set -probe-mac)")
        }
    }

    packets := gopacket.NewPacketSource(handle, handle.LinkType()).Packets()
    for {
        select {
        case <-ctx.Done():
            return nil
        case <-probe:
            if err := sendDiscover(handle, mac); err != nil {
                log.Printf("dhcp: probe failed: %v", err)
            }
        case pkt, ok := <-packets:
            if !ok {
                return nil
            }
            o, ok := offerFrom(pkt)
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

// broadcast DHCP DISCOVER. Flags 0x8000 asks servers to reply by broadcast, so every offer is visible
func sendDiscover(h *pcap.Handle, mac net.HardwareAddr) error {
    eth := layers.Ethernet{SrcMAC: mac, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeIPv4}
    ip := layers.IPv4{
        Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
        SrcIP: net.IPv4zero, DstIP: net.IPv4bcast,
    }
    udp := layers.UDP{SrcPort: 68, DstPort: 67}
    udp.SetNetworkLayerForChecksum(&ip)
    dhcp := layers.DHCPv4{
        Operation:    layers.DHCPOpRequest,
        HardwareType: layers.LinkTypeEthernet,
        HardwareLen:  6,
        Xid:          rand.Uint32(),
        Flags:        0x8000,
        ClientHWAddr: mac,
        Options: layers.DHCPOptions{
            layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
        },
    }
    buf := gopacket.NewSerializeBuffer()
    opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
    if err := gopacket.SerializeLayers(buf, opts, &eth, &ip, &udp, &dhcp); err != nil {
        return err
    }
    return h.WritePacketData(buf.Bytes())
}

// offerFrom extracts the server identity and handed-out settings from a DHCP reply.
func offerFrom(pkt gopacket.Packet) (Offer, bool) {
    layer := pkt.Layer(layers.LayerTypeDHCPv4)
    if layer == nil {
        return Offer{}, false
    }
    d := layer.(*layers.DHCPv4)
    if d.Operation != layers.DHCPOpReply {
        return Offer{}, false
    }

    var msgType layers.DHCPMsgType
    var server netip.Addr
    var routers, dns []netip.Addr
    for _, opt := range d.Options {
        switch opt.Type {
        case layers.DHCPOptMessageType:
            if len(opt.Data) == 1 {
                msgType = layers.DHCPMsgType(opt.Data[0])
            }
        case layers.DHCPOptServerID:
            server = addrFrom(opt.Data)
        case layers.DHCPOptRouter:
            routers = addrsFrom(opt.Data)
        case layers.DHCPOptDNS:
            dns = addrsFrom(opt.Data)
        }
    }
    if msgType != layers.DHCPMsgTypeOffer && msgType != layers.DHCPMsgTypeAck {
        return Offer{}, false
    }

    if !server.IsValid() { // fall back to the IP source address
        if ip4, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
            server = addrFrom(ip4.SrcIP)
        }
    }
    mac := ""
    if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
        mac = eth.SrcMAC.String()
    }
    if !server.IsValid() || mac == "" {
        return Offer{}, false
    }
    return Offer{Time: time.Now(), ServerIP: server, ServerMAC: mac, Routers: routers, DNS: dns}, true
}

func addrFrom(b []byte) netip.Addr {
    a, ok := netip.AddrFromSlice(b)
    if !ok {
        return netip.Addr{}
    }
    return a.Unmap()
}

// addrsFrom splits a DHCP option holding a list of 4-byte IPv4 addresses.
func addrsFrom(b []byte) []netip.Addr {
    var out []netip.Addr
    for i := 0; i+4 <= len(b); i += 4 {
        out = append(out, addrFrom(b[i:i+4]))
    }
    return out
}