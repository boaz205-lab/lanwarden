package main

import (
	"context"
	"log"
	"os"
	"os/signal"

	"lanwarden/internal/detect"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	alerts := make(chan detect.Alert)
	detectors := []detect.Detector{detect.Demo{}}
	for _, d := range detectors {
		go func(d detect.Detector) {
			if err := d.Run(ctx, alerts); err != nil {
				log.Printf("detector %s stopped: %v", d.Name(), err)
			}
		}(d)
	}
	for {
		select{
		case a := <-alerts:
			log.Printf("[%s] %s: %s", a.Severity, a.Detector, a.Message)
		case <-ctx.Done():
			log.Println("shutting down")
			return
		}
	}
}
