package dhcp

import (
    "context"
    "log"
    "time"

    "lanwarden/internal/detect"
    "lanwarden/internal/store"
)

// Source produces offers until ctx is cancelled.
type Source interface {
    Run(ctx context.Context, out chan<- Offer) error
}

// persist between runs, the trusted servers.
type State struct {
    Servers []string `json:"servers"`
}

type Detector struct {
    Cfg       Config
    Source    Source
    StatePath string
    Learn     time.Duration // learning period when there is no baseline; 0 skips learning
    Relearn   bool
}

func (d *Detector) Name() string { return "dhcp" }

func (d *Detector) Run(ctx context.Context, out chan<- detect.Alert) error {
    an := NewAnalyzer(d.Cfg)

    var st State
    if err := store.LoadJSON(d.StatePath, &st); err != nil {
        return err
    }
    an.Trust(st.Servers)

    learning := (len(st.Servers) == 0 || d.Relearn) && d.Learn > 0
    var learnDone <-chan time.Time // a nil channel never fires in a select
    if learning {
        an.SetLearning(true)
        learnDone = time.After(d.Learn)
        log.Printf("dhcp: learning trusted servers for %s", d.Learn)
    }
    defer func() {
        if !learning {
            d.save(an)
        }
    }()

    offers := make(chan Offer)
    srcErr := make(chan error, 1)
    go func() { srcErr <- d.Source.Run(ctx, offers) }()

    for {
        select {
        case <-ctx.Done():
            return nil
        case err := <-srcErr:
            return err
        case <-learnDone:
            an.SetLearning(false)
            learning = false
            d.save(an)
            log.Printf("dhcp: learning finished, trusted servers: %v", an.Servers())
        case o := <-offers:
            for _, a := range an.Observe(o) {
                select {
                case out <- a:
                case <-ctx.Done():
                    return nil
                }
            }
        }
    }
}

func (d *Detector) save(an *Analyzer) {
    if err := store.SaveJSON(d.StatePath, State{Servers: an.Servers()}); err != nil {
        log.Printf("dhcp: could not save state: %v", err)
    }
}