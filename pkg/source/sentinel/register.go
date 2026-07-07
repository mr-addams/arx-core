// ========================== pkg/source/sentinel — Registration ============================
//
//	Self-registering source plugin entry point.
//	Registers "sentinel" as an input type in the pkg/source registry.
package sentinel

import (
	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// init registers the "sentinel" source in the global registry.
// Called automatically when the package is imported.
//
// Factory:
//
//	cfg.Addr   → "ncs://<queue-name>" (NCS queue name)
//	cfg.Mode   → "" (default, opaque ThreatEvent) | "raw" (decoded *parser.LogEntry) — see MODE in source.go
//	opts.LogFn → log callback (nil is allowed)
//
// BuildOptions.Parser is ignored — sentinel-threat is already structured, no parser is needed.
func init() {
	pkgsource.Register("sentinel", func(cfg pkgsource.InputConfig, opts pkgsource.BuildOptions) (plugin.Source, error) {
		return New(cfg.Addr, cfg.Mode, opts.LogFn)
	})
	pkgsource.RegisterManifest("sentinel", (&SentinelSource{}).Manifest())
}
