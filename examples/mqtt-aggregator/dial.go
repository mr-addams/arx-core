// dialDiscoveryBroker is the discovery-publisher's tiny dialer.
// It mirrors pkg/sink/mqtt.dialBroker's behaviour (extract host:port
// from a tcp:// URL, default port 1883; ssl:// defaults to 8883) so
// the example's two outbound MQTT clients (the long-lived sinks and
// the one-shot discovery publisher) behave identically against the
// embedded broker.
//
// TLS support (Task 9.10.5a, Decision 12): for ssl:// / tls:// /
// mqtts:// schemes, builds a minimal *tls.Config{RootCAs: pool} from
// caCert (when non-empty) and dials via tls.Dial. The returned
// tls.Conn satisfies net.Conn, so paho.NewClient accepts it without
// changes. Client-verifies-server only — no mTLS on the discovery
// publisher (matches Decision 12's scope boundary: the broker
// proves its own identity, clients only verify).
//
// Kept in its own file so the wiring in discovery.go stays focused
// on the publish logic, not on URL parsing / TLS plumbing.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
)

func dialDiscoveryBroker(brokerURL, caCert string) (net.Conn, string, error) {
	u, err := url.Parse(brokerURL)
	if err != nil {
		return nil, "", fmt.Errorf("parse broker url %q: %w", brokerURL, err)
	}
	if u.Host == "" {
		return nil, "", fmt.Errorf("broker url %q has no host", brokerURL)
	}
	if u.Port() == "" {
		switch u.Scheme {
		case "tcp", "mqtt":
			u.Host = u.Host + ":1883"
		case "ssl", "tls", "mqtts":
			u.Host = u.Host + ":8883"
		}
	}
	switch u.Scheme {
	case "ssl", "tls", "mqtts":
		// Client-verifies-server only: build a minimal *tls.Config
		// with the operator-supplied CA pool (when set). When caCert
		// is empty, tls.Dial falls back to the system trust store,
		// which only works for public CAs — the demo's self-signed
		// loopback certs require the operator to pass the cert path
		// as caCert (main.go passes the server cert itself — see
		// the comment in main.go on self-signed reuse).
		tlsConfig := &tls.Config{}
		if caCert != "" {
			caPEM, err := os.ReadFile(caCert)
			if err != nil {
				return nil, "", fmt.Errorf("read ca cert: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, "", fmt.Errorf("ca cert %s: no valid certificates found", caCert)
			}
			tlsConfig.RootCAs = pool
		}
		conn, err := tls.Dial("tcp", u.Host, tlsConfig)
		if err != nil {
			return nil, "", fmt.Errorf("tls dial %q: %w", u.Host, err)
		}
		return conn, u.Host, nil
	default:
		conn, err := net.Dial("tcp", u.Host)
		if err != nil {
			return nil, "", fmt.Errorf("dial %q: %w", u.Host, err)
		}
		return conn, u.Host, nil
	}
}
