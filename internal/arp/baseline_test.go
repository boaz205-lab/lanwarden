package arp

import (
    "path/filepath"
    "testing"
    "time"
)

func TestLearningAbsorbsChanges(t *testing.T) {
    a := NewAnalyzer(DefaultConfig())
    a.SetLearning(true)
    now := time.Now()
    a.Observe(obs(now, "192.168.1.9", macA, OpUnknown))
    if got := a.Observe(obs(now.Add(time.Second), "192.168.1.9", macB, OpUnknown)); len(got) != 0 {
        t.Fatalf("learning should not alert, got %d", len(got))
    }
    a.SetLearning(false)
    got := a.Observe(obs(now.Add(2*time.Second), "192.168.1.9", macA, OpUnknown))
    if len(got) != 1 {
        t.Fatalf("want 1 alert after learning, got %d", len(got))
    }
}

func TestBaselineRoundTrip(t *testing.T) {
    path := filepath.Join(t.TempDir(), "baseline.json")
    a := NewAnalyzer(DefaultConfig())
    a.Observe(obs(time.Now(), "192.168.1.1", macA, OpUnknown))
    if err := SaveBaseline(path, a.Export()); err != nil {
        t.Fatal(err)
    }
    b, err := LoadBaseline(path)
    if err != nil {
        t.Fatal(err)
    }
    fresh := NewAnalyzer(DefaultConfig())
    fresh.Import(b)
    got := fresh.Observe(obs(time.Now(), "192.168.1.1", macB, OpReply))
    if len(got) != 1 {
        t.Fatalf("imported baseline should flag the change, got %d alerts", len(got))
    }
}