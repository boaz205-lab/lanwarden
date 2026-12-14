package arp

import (
    "encoding/json"
    "errors"
    "net/netip"
    "os"
    "path/filepath"
    "time"
)

type Baseline struct {
    Saved   time.Time         `json:"saved"`
    Entries map[string]string `json:"entries"` // IP -> MAC
}

// Export returns the analyzer's current bindings.
func (a *Analyzer) Export() Baseline {
    b := Baseline{Saved: time.Now(), Entries: map[string]string{}}
    for ip, e := range a.byIP {
        b.Entries[ip.String()] = e.mac
    }
    return b
}

// Import loads bindings saved by an earlier run. They are trusted as of now.
func (a *Analyzer) Import(b Baseline) {
    now := time.Now()
    for s, mac := range b.Entries {
        ip, err := netip.ParseAddr(s)
        if err != nil {
            continue
        }
        a.byIP[ip] = &entry{mac: mac, lastSeen: now}
        if a.ipsByMAC[mac] == nil {
            a.ipsByMAC[mac] = map[netip.Addr]bool{}
        }
        a.ipsByMAC[mac][ip] = true
    }
}

// LoadBaseline returns an empty Baseline if the file does not exist yet.
func LoadBaseline(path string) (Baseline, error) {
    data, err := os.ReadFile(path)
    if errors.Is(err, os.ErrNotExist) {
        return Baseline{}, nil
    }
    if err != nil {
        return Baseline{}, err
    }
    var b Baseline
    if err := json.Unmarshal(data, &b); err != nil {
        return Baseline{}, err
    }
    return b, nil
}

// SaveBaseline writes to a temp file and renames it, so a crash can't leave half a file.
func SaveBaseline(path string, b Baseline) error {
    data, err := json.MarshalIndent(b, "", "  ")
    if err != nil {
        return err
    }
    if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
        return err
    }
    tmp := path + ".tmp"
    if err := os.WriteFile(tmp, data, 0o644); err != nil {
        return err
    }
    return os.Rename(tmp, path)
}