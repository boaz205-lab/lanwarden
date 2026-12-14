package arp

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Op int

const (
	OpUnknown Op = iota
	OpRequest
	OpReply
)

type Observation struct {
	Time time.Time
	IP netip.Addr
	MAC string
	Op Op
}

func NormalizeMAC(s string) (string, error) {//accept aa:bb..., aa-bb.., a:b.. forms
	parts := strings.FieldsFunc(s, func(r rune) bool {return r == ':' || r == '-' })
	if len(parts) != 6 {
		return "", fmt.Errorf("bad MAC %q", s)
	}
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		if _, err := strconv.ParseUint(p, 16, 8); err != nil || len(p) != 2{
			return "", fmt.Errorf("nad MAC %q", s)
		}
		parts[i] = strings.ToLower(p)
	}
	return strings.Join(parts, ":"), nil
}	