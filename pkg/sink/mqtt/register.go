// ========================== Module: pkg/sink/mqtt — Registration =========================
//   Self-registering sink plugin entry point.
//   Called from: main.go → plugin registration during init().
//
//   No build-tag: paho.golang is a lightweight client (not an embedded broker),
//   so the sink is always compiled in (Decision 5: build-tag only for
//   with_mqtt_broker mode in pkg/source/mqtt/broker_impl.go).

package mqtt

import (
	"context"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// init registers the "mqtt" sink with the global sink registry.
//
// The factory parses SinkConfig, dials the broker, performs MQTT CONNECT,
// and returns a *Sink ready to publish. If the broker is unreachable at
// startup, the factory returns a clear error — better to fail at
// pipeline assembly than to silently buffer events that will never be
// sent. (See sink.go "PACKAGE-LEVEL CHOICE" comment for the rationale
// behind eager connect.)
func init() {
	pkgsink.Register("mqtt", func(_ context.Context, cfg pkgsink.SinkConfig) (plugin.Sink, error) {
		return NewSink(cfg, cfg.Formatter)
	})
	pkgsink.RegisterManifest("mqtt", (&Sink{}).Manifest())
}
