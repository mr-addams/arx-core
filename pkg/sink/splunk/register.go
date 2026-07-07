// ========================== Module: pkg/sink/splunk — Registration =======================
//   Self-registering sink plugin entry point.
//   Called from: main.go → plugin registration during init().
//
//   No build-tag: the sink is a plain HTTP client (stdlib net/http), so it is
//   always compiled in — same as pkg/sink/loki and pkg/sink/mqtt (Decision 5
//   there gates only the embedded-broker source side, not the client-egress
//   sink side).

package splunk

import (
	"context"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// init registers the "splunk" sink with the global sink registry.
//
// The factory parses SinkConfig and constructs the HTTP client (and, if
// TLS material is configured, the tls.Config). Unlike the MQTT sink,
// construction never blocks on a network round-trip — the first HTTP
// request happens on the first flush, not at NewSink time — so a
// misconfigured or unreachable Splunk HEC instance only surfaces once
// events start flowing.
func init() {
	pkgsink.Register("splunk", func(_ context.Context, cfg pkgsink.SinkConfig) (plugin.Sink, error) {
		return NewSink(cfg, cfg.Formatter)
	})
	pkgsink.RegisterManifest("splunk", (&Sink{}).Manifest())
}
