package arp

import (
    "context"
    "log"
    "time"

    "lanwarden/internal/detect"
)

// Source produces observations until ctx is cancelled.
type Source interface {
    Run(ctx context.Context, out chan<- Observation) error
}

type Detector struct {
    Cfg          Config
    Source       Source
    BaselinePath string
    Learn        time.Duration // learning period when there is no baseline; 0 skips learning
    Relearn      bool          // learn again even if a baseline exists
}

func (d *Detector) Name() string { return "arp" }

func (d *Detector) Run(ctx context.Context, out chan<- detect.Alert) error {
    an := NewAnalyzer(d.Cfg)

    base, err := LoadBaseline(d.BaselinePath)
    if err != nil {
        return err
    }
    an.Import(base)

    learning := (len(base.Entries) == 0 || d.Relearn) && d.Learn > 0
    var learnDone <-chan time.Time // a nil channel never fires in a select
    if learning {
        an.SetLearning(true)
        learnDone = time.After(d.Learn)
        log.Printf("arp: learning baseline for %s", d.Learn)
    }
    defer func() {
        if !learning { // never save a half-learned baseline
            d.save(an)
        }
    }()

    obs := make(chan Observation)
    srcErr := make(chan error, 1)
    go func() { srcErr <- d.Source.Run(ctx, obs) }()

    saveTick := time.NewTicker(5 * time.Minute)
    defer saveTick.Stop()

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
            log.Println("arp: learning finished, baseline saved")
        case <-saveTick.C:
            if !learning {
                d.save(an)
            }
        case o := <-obs:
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
    if err := SaveBaseline(d.BaselinePath, an.Export()); err != nil {
        log.Printf("arp: could not save baseline: %v", err)
    }
}