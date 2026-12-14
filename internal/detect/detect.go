package detect

import (
	"context"
	"time"
)

type Severity string

const (
	Info Severity = "info"
	Warn Severity = "warn"
	Critical Severity = "critical"
)

type Alert struct {
	Time time.Time
	Detector string
	Severity Severity
	Message string
	Details map[string]string
}

type Detector interface { //impliment by every module
	Name() string
	Run(ctx context.Context, out chan<- Alert) error 
}

type Demo struct{}

func (Demo) Name() string { return "deno"}

func (Demo) Run(ctx context.Context, out chan<- Alert) error {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select{
		case <-ctx.Done():
			return nil
		case <-t.C:
			a := Alert{Time: time.Now(), Detector: "demo", Severity: Info, Message: "plumbing works"}
			select {
			case out <- a:
			case <-ctx.Done():
				return nil
			}
		}
	}
}