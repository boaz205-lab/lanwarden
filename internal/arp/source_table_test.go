package arp

import (
    "reflect"
    "testing"
    "time"
)

func TestParseTable(t *testing.T) {
    linux := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:01     *        eth0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
`
    windows := `
Interface: 192.168.1.5 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
`
    macos := `? (192.168.1.1) at a:b:c:d:e:1 on en0 ifscope [ethernet]
? (192.168.1.77) at (incomplete) on en0 ifscope [ethernet]
`
    tests := []struct {
        name string
        text string
        want []string
    }{
        {"linux", linux, []string{"192.168.1.1 aa:bb:cc:dd:ee:01"}},
        {"windows", windows, []string{"192.168.1.1 aa:bb:cc:dd:ee:01"}},
        {"macos", macos, []string{"192.168.1.1 0a:0b:0c:0d:0e:01"}},
    }
    for _, tc := range tests {
        t.Run(tc.name, func(t *testing.T) {
            var got []string
            for _, o := range ParseTable(tc.text, time.Now()) {
                got = append(got, o.IP.String()+" "+o.MAC)
            }
            if !reflect.DeepEqual(got, tc.want) {
                t.Errorf("got %v, want %v", got, tc.want)
            }
        })
    }
}