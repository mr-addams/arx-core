// dialDiscoveryBroker is the discovery-publisher's tiny TCP dialer.
// It mirrors pkg/sink/mqtt.dialBroker's behaviour (extract host:port
// from a tcp:// URL, default port 1883) so the example's two
// outbound MQTT clients (the long-lived sinks and the one-shot
// discovery publisher) behave identically against the embedded
// broker.
//
// Kept in its own file so the wiring in discovery.go stays focused
// on the publish logic, not on URL parsing.
package main

import (
	"fmt"
	"net"
	"net/url"
)

func dialDiscoveryBroker(brokerURL string) (net.Conn, string, error) {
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
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		return nil, "", fmt.Errorf("dial %q: %w", u.Host, err)
	}
	return conn, u.Host, nil
}
