package alert

import (
    "bytes"
    "encoding/json"
    "fmt"
    "log"
    "net/http"
    "os"
    "strings"
    "sync"

    "lanwarden/internal/detect"
)

// Sink is anywhere an alert can go.
type Sink interface {
    Send(a detect.Alert) error
}

// LogSink prints to the standard logger.
type LogSink struct{}

func (LogSink) Send(a detect.Alert) error {
    log.Printf("[%s] %s: %s %v", a.Severity, a.Detector, a.Message, a.Details)
    return nil
}

// JSONLSink appends one JSON object per line to a file.
type JSONLSink struct {
    Path string
    mu   sync.Mutex
}

func (s *JSONLSink) Send(a detect.Alert) error {
    s.mu.Lock()
    defer s.mu.Unlock()
    f, err := os.OpenFile(s.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
    if err != nil {
        return err
    }
    defer f.Close()
    return json.NewEncoder(f).Encode(a)
}

// WebhookSink POSTs the alert as JSON.
type WebhookSink struct {
    URL    string
    Client *http.Client
}

func (s WebhookSink) Send(a detect.Alert) error {
    body, err := json.Marshal(a)
    if err != nil {
        return err
    }
    resp, err := s.Client.Post(s.URL, "application/json", bytes.NewReader(body))
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    if resp.StatusCode >= 300 {
        return fmt.Errorf("webhook replied %s", resp.Status)
    }
    return nil
}

// NtfySink posts a plain-text notification to an ntfy topic URL.
type NtfySink struct {
    URL    string
    Client *http.Client
}

func (s NtfySink) Send(a detect.Alert) error {
    req, err := http.NewRequest(http.MethodPost, s.URL, strings.NewReader(a.Message))
    if err != nil {
        return err
    }
    req.Header.Set("Title", "lanwarden: "+a.Detector+" ("+string(a.Severity)+")")
    if a.Severity == detect.Critical {
        req.Header.Set("Priority", "urgent")
    }
    resp, err := s.Client.Do(req)
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    if resp.StatusCode >= 300 {
        return fmt.Errorf("ntfy replied %s", resp.Status)
    }
    return nil
}

// Multi fans one alert out to several sinks. A failing sink never blocks the others.
type Multi []Sink

func (m Multi) Send(a detect.Alert) error {
    for _, s := range m {
        if err := s.Send(a); err != nil {
            log.Printf("alert sink failed: %v", err)
        }
    }
    return nil
}

// MinSeverity only passes alerts at or above Min to Next.
type MinSeverity struct {
    Min  detect.Severity
    Next Sink
}

func (m MinSeverity) Send(a detect.Alert) error {
    if a.Severity.Rank() < m.Min.Rank() {
        return nil
    }
    return m.Next.Send(a)
}