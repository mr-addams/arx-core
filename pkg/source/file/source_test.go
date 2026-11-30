// ========================== pkg/source/file — tests ==========================================
//   Tests: ReadsLines, StopOnCtxCancel, ParseError, InvalidPath,
//   MalformedLineQuoted (control bytes are escaped, not raw), MalformedLineTruncated (>80 chars).

package file_test

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/parser"
	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/source/file"
)

const validLine = `1.2.3.4 - - [02/Apr/2026:00:26:49 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0" "1.2.3.4"` + "\n"

const invalidLine = "not a log line\n"

func combinedParser() parser.Parser { return &parser.CombinedParser{} }

func nopLog(_, _, _ string) {}

func TestFileSource_ReadsLines(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "access-*.log")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	f.Close()

	src, err := file.NewFileSource(path, combinedParser(), 5*time.Second, nopLog)
	if err != nil {
		t.Fatal(err)
	}

	out := make(chan *plugin.Event, 8)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		_ = src.Run(ctx, out)
	}()

	time.Sleep(100 * time.Millisecond)

	f2, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.WriteString(validLine + validLine)
	f2.Close()

	var got []*parser.LogEntry
	deadline := time.After(2 * time.Second)
loop:
	for {
		select {
		case ev := <-out:
			got = append(got, parser.UnwrapLogEntry(ev))
			if len(got) == 2 {
				break loop
			}
		case <-deadline:
			break loop
		}
	}

	if len(got) != 2 {
		t.Fatalf("want 2 entries, got %d", len(got))
	}
	for _, e := range got {
		if e.RealIP != "1.2.3.4" {
			t.Errorf("unexpected IP %q", e.RealIP)
		}
	}
}

func TestFileSource_StopOnCtxCancel(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "access-*.log")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	f.Close()

	src, err := file.NewFileSource(path, combinedParser(), 5*time.Second, nopLog)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan *plugin.Event, 8)

	done := make(chan error, 1)
	go func() {
		done <- src.Run(ctx, out)
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run() returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return after ctx cancel")
	}
}

func TestFileSource_ParseError(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "access-*.log")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	f.Close()

	src, err := file.NewFileSource(path, combinedParser(), 5*time.Second, nopLog)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	out := make(chan *plugin.Event, 8)
	go func() { _ = src.Run(ctx, out) }()

	time.Sleep(100 * time.Millisecond)

	f2, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.WriteString(invalidLine + validLine)
	f2.Close()

	var got []*parser.LogEntry
	deadline := time.After(2 * time.Second)
loop:
	for {
		select {
		case ev := <-out:
			got = append(got, parser.UnwrapLogEntry(ev))
			if len(got) == 1 {
				break loop
			}
		case <-deadline:
			break loop
		}
	}

	if len(got) != 1 {
		t.Fatalf("want 1 valid entry, got %d", len(got))
	}

	time.Sleep(50 * time.Millisecond)
	stats := src.Stats()
	if stats.ParseErrors != 1 {
		t.Errorf("want ParseErrors=1, got %d", stats.ParseErrors)
	}
}

func TestFileSource_InvalidPath(t *testing.T) {
	_, err := file.NewFileSource("", combinedParser(), 5*time.Second, nopLog)
	if err == nil {
		t.Fatal("want error for empty path, got nil")
	}
}

// ----------------------------------------------------------------------------------------
// Test 5: a malformed line with a raw ANSI escape (0x1b) is logged quoted —
// the debug message must contain no raw 0x1b byte and must contain the
// escaped \x1b[31m text (attacker-controlled input cannot forge log output).
// ----------------------------------------------------------------------------------------
func TestFileSource_MalformedLineQuoted(t *testing.T) {
	msgs := writeTailedLine(t, "\x1b[31mnot a log line\n")
	if len(msgs) == 0 {
		t.Fatal("expected a malformed-line debug message")
	}
	for _, m := range msgs {
		if strings.Contains(m, "\x1b") {
			t.Errorf("debug message must not contain a raw 0x1b byte: %q", m)
		}
		if !strings.Contains(m, `\x1b[31m`) {
			t.Errorf("debug message must contain the quoted \\x1b[31m text: %q", m)
		}
	}
}

// ----------------------------------------------------------------------------------------
// Test 6: a malformed line longer than 80 characters is truncated in the debug
// message: the first 80 characters are kept, the rest dropped.
// ----------------------------------------------------------------------------------------
func TestFileSource_MalformedLineTruncated(t *testing.T) {
	msgs := writeTailedLine(t, strings.Repeat("a", 200)+"\n")
	if len(msgs) == 0 {
		t.Fatal("expected a malformed-line debug message")
	}
	for _, m := range msgs {
		if !strings.Contains(m, strings.Repeat("a", 80)) {
			t.Errorf("debug message must keep the first 80 chars: %q", m)
		}
		if strings.Contains(m, strings.Repeat("a", 81)) {
			t.Errorf("debug message must truncate after 80 chars: %q", m)
		}
	}
}

// writeTailedLine writes one line to a fresh tailed file and returns the
// PARSER-tag messages captured while the source processes it.
//
// Shared by the quoted and truncated malformed-line tests so both exercise the
// same tail→parse→log path without duplicating the setup.
func writeTailedLine(t *testing.T, line string) []string {
	t.Helper()

	f, err := os.CreateTemp(t.TempDir(), "access-*.log")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	f.Close()

	var mu sync.Mutex
	var msgs []string
	// Filter to the PARSER tag: the tail reader also logs via logFn (tag "TAIL",
	// e.g. "watching started"), which must not be confused with the malformed-line message.
	logFn := func(tag, msg, _ string) {
		if tag != "PARSER" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		msgs = append(msgs, msg)
	}

	src, err := file.NewFileSource(path, combinedParser(), 5*time.Second, logFn)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	out := make(chan *plugin.Event, 8)
	go func() { _ = src.Run(ctx, out) }()

	time.Sleep(100 * time.Millisecond)

	f2, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.WriteString(line)
	f2.Close()

	// Wait for the debug message to be captured.
	deadline := time.After(2 * time.Second)
loop:
	for {
		mu.Lock()
		n := len(msgs)
		mu.Unlock()
		if n > 0 {
			break loop
		}
		select {
		case <-deadline:
			break loop
		case <-time.After(20 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()
	return msgs
}
