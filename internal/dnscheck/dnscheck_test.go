package dnscheck

import (
    "context"
    "net"
    "net/netip"
    "testing"
    "time"
)

type lookupFunc func(host string) ([]string, error)

func (f lookupFunc) LookupHost(_ context.Context, host string) ([]string, error) { return f(host) }

var (
    notFound = &net.DNSError{Err: "no such host", IsNotFound: true}
    timedOut = &net.DNSError{Err: "i/o timeout", IsTimeout: true}
)

func testConfig() Config {
    cfg := DefaultConfig()
    cfg.Timeout = time.Second
    cfg.Canaries["canary.example.net"] = []netip.Addr{netip.MustParseAddr("203.0.113.7")}
    return cfg
}

func honest() lookupFunc {
    return func(host string) ([]string, error) {
        if host == "canary.example.net" {
            return []string{"203.0.113.7"}, nil
        }
        return nil, notFound
    }
}

func TestHonestResolverRaisesNothing(t *testing.T) {
    silent := lookupFunc(func(string) ([]string, error) { return nil, timedOut })
    d := New(testConfig(), honest(), silent)
    if got := d.checkOnce(context.Background()); len(got) != 0 {
        t.Fatalf("want no alerts, got %+v", got)
    }
}

func TestLyingResolver(t *testing.T) {
    liar := lookupFunc(func(string) ([]string, error) { return []string{"6.6.6.6"}, nil })
    d := New(testConfig(), liar, nil)
    got := d.checkOnce(context.Background())
    rules := map[string]bool{}
    for _, a := range got {
        rules[a.Details["rule"]] = true
    }
    if len(got) != 2 || !rules["dns-canary-mismatch"] || !rules["dns-nxdomain-hijack"] {
        t.Fatalf("want canary-mismatch and nxdomain-hijack, got %+v", got)
    }
}

func TestInterceptionDetected(t *testing.T) {
    answers := lookupFunc(func(string) ([]string, error) { return []string{"93.184.216.34"}, nil })
    d := New(DefaultConfig(), honest(), answers)
    got := d.checkOnce(context.Background())
    if len(got) != 1 || got[0].Details["rule"] != "dns-intercept" {
        t.Fatalf("want one dns-intercept alert, got %+v", got)
    }
}