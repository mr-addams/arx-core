// ========================== Module: pkg/sink/loki — HTTP push sink =======================
//   Publishes pipeline events to Grafana Loki via POST {url}/loki/api/v1/push.
//   Batches Write() calls behind a size/time-triggered flush — unlike the MQTT
//   sink (one Publish per Write), Loki's push API is designed for batched
//   streams, and batching amortises HTTP overhead. Close() performs a final
//   flush of any buffered lines before releasing resources.
//
//   TLS: unlike mqtt's dialBroker (plain-TCP-only, TD-08), this sink builds a
//   real *tls.Config from tlsCert/tlsKey/caCert when https:// is used — see
//   config.go package comment for the rationale (net/http handles TLS
//   automatically; client-cert/CA wiring is cheap enough to do here).

package loki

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

// logLine is one buffered event awaiting flush.
type logLine struct {
	tsNano int64  // event.Envelope.Timestamp.UnixNano()
	line   string // formatter.Format(event) output
}

// Sink — Loki HTTP push sink. See package comment for the batching/TLS
// rationale.
type Sink struct {
	name      string
	cfg       *parsedConfig
	formatter format.Formatter
	client    *http.Client

	mu     sync.Mutex
	buffer []logLine

	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	eventsWritten atomic.Int64
	dropped       atomic.Int64
	errors        atomic.Int64
}

// NewSink creates a new Loki sink. formatter is required (no built-in
// default, same contract as mqtt). Starts a background goroutine that
// flushes the buffer every cfg.flushInterval even if batchSize is not
// reached.
func NewSink(cfg pkgsink.SinkConfig, formatter format.Formatter) (*Sink, error) {
	if formatter == nil {
		return nil, fmt.Errorf("loki sink: formatter must not be nil")
	}
	parsed, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}
	httpClient, err := buildHTTPClient(parsed)
	if err != nil {
		return nil, fmt.Errorf("loki sink %s: %w", parsed.url, err)
	}
	s := &Sink{
		name:      "loki:" + parsed.url,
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

// Write serializes event via the injected Formatter, extracts the
// nanosecond timestamp from event.Envelope.Timestamp, and appends it to the
// buffer. If the buffer reaches cfg.batchSize, triggers an immediate flush.
func (s *Sink) Write(ctx context.Context, event *plugin.Event) error {
	if event == nil {
		s.errors.Add(1)
		return fmt.Errorf("loki sink %s: nil event", s.name)
	}
	line, err := s.formatter.Format(event)
	if err != nil {
		s.errors.Add(1)
		return fmt.Errorf("loki sink %s: format: %w", s.name, err)
	}
	s.mu.Lock()
	s.buffer = append(s.buffer, logLine{tsNano: event.Envelope.Timestamp.UnixNano(), line: string(line)})
	shouldFlush := len(s.buffer) >= s.cfg.batchSize
	s.mu.Unlock()
	if shouldFlush {
		return s.flush(ctx)
	}
	return nil
}

// flush drains the current buffer and POSTs it to Loki as a single stream.
// No-op if the buffer is empty (avoids a wasted HTTP request from the timer
// firing on an idle sink). On success, increments eventsWritten by the
// number of flushed lines. On failure, increments dropped by the same count
// AND errors by 1 — this sink does not retry or requeue (out of scope, see
// DECISIONS.md); a failed batch is lost.
func (s *Sink) flush(ctx context.Context) error {
	s.mu.Lock()
	if len(s.buffer) == 0 {
		s.mu.Unlock()
		return nil
	}
	lines := s.buffer
	s.buffer = nil
	s.mu.Unlock()

	body, err := buildPushBody(s.cfg.labels, lines)
	if err != nil {
		s.errors.Add(1)
		s.dropped.Add(int64(len(lines)))
		return fmt.Errorf("loki sink %s: encode: %w", s.name, err)
	}
	if err := s.postBatch(ctx, body); err != nil {
		s.errors.Add(1)
		s.dropped.Add(int64(len(lines)))
		return fmt.Errorf("loki sink %s: push: %w", s.name, err)
	}
	s.eventsWritten.Add(int64(len(lines)))
	return nil
}

// buildPushBody constructs the Loki push API JSON body:
//
//	{"streams":[{"stream": labels, "values": [["<ts_nano_str>", "<line>"], ...]}]}
func buildPushBody(labels map[string]string, lines []logLine) ([]byte, error) {
	values := make([][]string, 0, len(lines))
	for _, l := range lines {
		values = append(values, []string{strconv.FormatInt(l.tsNano, 10), l.line})
	}
	body := map[string]any{
		"streams": []map[string]any{
			{"stream": labels, "values": values},
		},
	}
	return json.Marshal(body)
}

// postBatch sends body to {cfg.url}/loki/api/v1/push. Sets Content-Type,
// optional Content-Encoding: gzip (compressing body first), optional
// X-Scope-OrgID, optional HTTP Basic Auth. Treats any non-2xx response as
// an error.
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.url+"/loki/api/v1/push", bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if contentEncoding != "" {
		req.Header.Set("Content-Encoding", contentEncoding)
	}
	if s.cfg.tenantID != "" {
		req.Header.Set("X-Scope-OrgID", s.cfg.tenantID)
	}
	if s.cfg.username != "" {
		req.SetBasicAuth(s.cfg.username, s.cfg.password)
	}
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

// Manifest returns the static manifest for the Loki sink.
func (s *Sink) Manifest() plugin.Manifest {
	return plugin.Manifest{
		PluginID:      "loki",
		PluginVersion: pluginVersion,
		Role:          plugin.RoleSink,
		InputType:     plugin.TypeScoredEvent,
		OutputType:    plugin.TypeNone,
		Tags:          []string{"loki", "sink", "egress", "observability", "logs"},
	}
}
