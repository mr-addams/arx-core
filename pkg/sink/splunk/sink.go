// ========================== Module: pkg/sink/splunk — HTTP push sink =====================
//   Publishes pipeline events to Splunk HEC via POST {url}/services/collector/event.
//   Batches Write() calls behind a size/time-triggered flush — unlike the MQTT
//   sink (one Publish per Write), Splunk's HEC JSON event endpoint is designed
//   for batched event-streams, and batching amortises HTTP overhead. Close()
//   performs a final flush of any buffered lines before releasing resources.
//
//   TLS: unlike mqtt's dialBroker (plain-TCP-only, TD-08), this sink builds a
//   real *tls.Config from tlsCert/tlsKey/caCert when https:// is used — see
//   config.go package comment for the rationale (net/http handles TLS
//   automatically; client-cert/CA wiring is cheap enough to do here).

package splunk

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
	"github.com/mr-addams/arx-core/pkg/sink/format"
)

const pluginVersion = "0.1.0"

// splunkLogLine is one buffered event awaiting flush.
type splunkLogLine struct {
	tsSeconds float64 // event.Envelope.Timestamp as fractional unix epoch seconds
	line      string  // formatter.Format(event) output
}

// Sink — Splunk HEC HTTP push sink. See package comment for the batching/TLS
// rationale.
type Sink struct {
	name      string
	cfg       *parsedConfig
	formatter format.Formatter
	client    *http.Client

	mu     sync.Mutex
	buffer []splunkLogLine

	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	eventsWritten atomic.Int64
	dropped       atomic.Int64
	errors        atomic.Int64
}

// NewSink creates a new Splunk HEC sink. formatter is required (no built-in
// default, same contract as mqtt). Starts a background goroutine that flushes
// the buffer every cfg.flushInterval even if batchSize is not reached.
func NewSink(cfg pkgsink.SinkConfig, formatter format.Formatter) (*Sink, error) {
	if formatter == nil {
		return nil, fmt.Errorf("splunk sink: formatter must not be nil")
	}
	parsed, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}
	httpClient, err := buildHTTPClient(parsed)
	if err != nil {
		return nil, fmt.Errorf("splunk sink %s: %w", parsed.url, err)
	}
	s := &Sink{
		name:      "splunk:" + parsed.url,
		cfg:       parsed,
		formatter: formatter,
		client:    httpClient,
		stopCh:    make(chan struct{}),
	}
	s.wg.Add(1)
	go s.flushLoop()
	return s, nil
}

// buildHTTPClient constructs the *http.Client used for pushes. When tlsCert/
// tlsKey/caCert are set, builds a *tls.Config and installs it on a custom
// *http.Transport. When none are set, http.DefaultTransport-equivalent
// behaviour is used (https:// still works — net/http's default transport
// already validates against the system trust store).
func buildHTTPClient(parsed *parsedConfig) (*http.Client, error) {
	if parsed.tlsCert == "" && parsed.tlsKey == "" && parsed.caCert == "" {
		// Plain default transport, https:// still TLS-verified automatically.
		return &http.Client{Timeout: 30 * time.Second}, nil
	}
	tlsConfig := &tls.Config{}
	if parsed.tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(parsed.tlsCert, parsed.tlsKey)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	if parsed.caCert != "" {
		caPEM, err := os.ReadFile(parsed.caCert)
		if err != nil {
			return nil, fmt.Errorf("read ca cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("ca cert %s: no valid certificates found", parsed.caCert)
		}
		tlsConfig.RootCAs = pool
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}, nil
}

// flushLoop runs in its own goroutine (started by NewSink) and flushes the
// buffer every cfg.flushInterval. Exits when stopCh is closed (by Close).
func (s *Sink) flushLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.flush(context.Background())
		case <-s.stopCh:
			return
		}
	}
}

// Name returns the sink identifier.
func (s *Sink) Name() string { return s.name }

// Write serializes event via the injected Formatter, extracts a fractional
// unix-epoch timestamp from event.Envelope.Timestamp, and appends it to the
// buffer. If the buffer reaches cfg.batchSize, triggers an immediate flush.
func (s *Sink) Write(ctx context.Context, event *plugin.Event) error {
	if event == nil {
		s.errors.Add(1)
		return fmt.Errorf("splunk sink %s: nil event", s.name)
	}
	line, err := s.formatter.Format(event)
	if err != nil {
		s.errors.Add(1)
		return fmt.Errorf("splunk sink %s: format: %w", s.name, err)
	}
	tsSeconds := float64(event.Envelope.Timestamp.UnixNano()) / 1e9
	s.mu.Lock()
	s.buffer = append(s.buffer, splunkLogLine{tsSeconds: tsSeconds, line: string(line)})
	shouldFlush := len(s.buffer) >= s.cfg.batchSize
	s.mu.Unlock()
	if shouldFlush {
		return s.flush(ctx)
	}
	return nil
}

// flush drains the current buffer and POSTs it to Splunk HEC as a single batch.
// No-op if the buffer is empty (avoids a wasted HTTP request from the timer
// firing on an idle sink). On success, increments eventsWritten by the number
// of flushed lines. On failure, increments dropped by the same count AND errors
// by 1 — this sink does not retry or requeue (out of scope, see DECISIONS.md);
// a failed batch is lost.
func (s *Sink) flush(ctx context.Context) error {
	s.mu.Lock()
	if len(s.buffer) == 0 {
		s.mu.Unlock()
		return nil
	}
	lines := s.buffer
	s.buffer = nil
	s.mu.Unlock()

	body, err := buildPushBody(s.cfg, lines)
	if err != nil {
		s.errors.Add(1)
		s.dropped.Add(int64(len(lines)))
		return fmt.Errorf("splunk sink %s: encode: %w", s.name, err)
	}
	if err := s.postBatch(ctx, body); err != nil {
		s.errors.Add(1)
		s.dropped.Add(int64(len(lines)))
		return fmt.Errorf("splunk sink %s: push: %w", s.name, err)
	}
	s.eventsWritten.Add(int64(len(lines)))
	return nil
}

// buildEventObject returns the JSON bytes of a single HEC event object.
// Optional fields (sourceType, source, index, host) are omitted when empty,
// letting the HEC token defaulting, Splunk transforms, or index routing take
// over.
func buildEventObject(cfg *parsedConfig, l splunkLogLine) ([]byte, error) {
	obj := map[string]any{
		"time":  json.Number(strconv.FormatFloat(l.tsSeconds, 'f', 3, 64)),
		"event": l.line,
	}
	if cfg.sourceType != "" {
		obj["sourcetype"] = cfg.sourceType
	}
	if cfg.source != "" {
		obj["source"] = cfg.source
	}
	if cfg.index != "" {
		obj["index"] = cfg.index
	}
	if cfg.host != "" {
		obj["host"] = cfg.host
	}
	return json.Marshal(obj)
}

// buildPushBody constructs the Splunk HEC event-stream request body: a
// concatenation of JSON event objects with no wrapping array, no commas,
// and no newlines. HEC JSON event streaming accepts multiple {"time":...,
// "event":...} objects back-to-back.
func buildPushBody(cfg *parsedConfig, lines []splunkLogLine) ([]byte, error) {
	var buf bytes.Buffer
	for _, l := range lines {
		obj, err := buildEventObject(cfg, l)
		if err != nil {
			return nil, err
		}
		buf.Write(obj)
	}
	return buf.Bytes(), nil
}

// postBatch sends body to {cfg.url}/services/collector/event. Sets Content-Type,
// optional Content-Encoding: gzip (compressing body first), and the mandatory
// "Authorization: Splunk <token>" header. Treats any non-2xx response as an
// error.
func (s *Sink) postBatch(ctx context.Context, body []byte) error {
	reqBody := body
	contentEncoding := ""
	if s.cfg.gzip {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(body); err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		if err := gw.Close(); err != nil {
			return fmt.Errorf("gzip close: %w", err)
		}
		reqBody = buf.Bytes()
		contentEncoding = "gzip"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.url+"/services/collector/event", bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if contentEncoding != "" {
		req.Header.Set("Content-Encoding", contentEncoding)
	}
	req.Header.Set("Authorization", "Splunk "+s.cfg.token)
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("http do: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

// Close stops the flush-loop goroutine, performs a final flush of any
// buffered lines, and is idempotent (safe to call multiple times).
func (s *Sink) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.wg.Wait()
		firstErr = s.flush(context.Background())
	})
	return firstErr
}

// Stats returns a point-in-time snapshot of operational counters.
func (s *Sink) Stats() plugin.SinkStats {
	return plugin.SinkStats{
		EventsWritten: s.eventsWritten.Load(),
		Dropped:       s.dropped.Load(),
		Errors:        s.errors.Load(),
	}
}

// Manifest returns the static manifest for the Splunk sink.
func (s *Sink) Manifest() plugin.Manifest {
	return plugin.Manifest{
		PluginID:      "splunk",
		PluginVersion: pluginVersion,
		Role:          plugin.RoleSink,
		InputType:     plugin.TypeScoredEvent,
		OutputType:    plugin.TypeNone,
		Tags:          []string{"splunk", "sink", "egress", "observability", "logs"},
	}
}
