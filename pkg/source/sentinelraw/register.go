// ========================== pkg/source/sentinelraw — Registration ========================
//   Self-registering source plugin entry point.
//   Registers "sentinel-raw" as an input type in the pkg/source registry.

package sentinelraw

import (
	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// init registers the "sentinel-raw" source in the global registry.
// Invoked automatically when this package is imported.
//
// Factory contract:
//
//	cfg.Addr   → "ncs://<queue-name>" (the NCS queue name to attach to)
//	opts.LogFn → log callback (nil is acceptable)
//
// BuildOptions.Parser is ignored — the wire format is already structured
// (*parser.LogEntry JSON), so a line-parser is not needed. The Pop loop
// calls json.Unmarshal directly, then wraps via parser.WrapLogEntry.
func init() {
	pkgsource.Register("sentinel-raw", func(cfg pkgsource.InputConfig, opts pkgsource.BuildOptions) (plugin.Source, error) {
		return New(cfg.Addr, opts.LogFn)
	})
	pkgsource.RegisterManifest("sentinel-raw", (&SentinelRawSource{}).Manifest())
}
