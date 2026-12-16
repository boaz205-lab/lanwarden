package detect

import (
	"context"
	"time"
)

type Severity string

const (
	Info     Severity = "info"
	Warn     Severity = "warn"
	Critical Severity = "critical"
)

type Alert struct {
	Time     time.Time         `json:"time"`
	Detector string            `json:"detector"`
	Severity Severity          `json:"severity"`
	Message  string            `json:"message"`
	Details  map[string]string `json:"details,omitempty"`
	Host     string            `json:"host,omitempty"`
}

type Detector interface { //impliment by every module
	Name() string
	Run(ctx context.Context, out chan<- Alert) error
}

func (s Severity) Rank() int { //rank orders so sink filters by a minimum
	switch s {
	case Critical:
		return 3
	case Warn:
		return 2
	default:
		return 1
	}
}
