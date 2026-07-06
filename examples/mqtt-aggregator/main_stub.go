//go:build !with_mqtt_broker

// Stub main — present so the example builds WITHOUT the
// `with_mqtt_broker` build tag (T14.1 verification: `go build ./...`).
// The real pipeline lives in main.go which is gated by the
// `with_mqtt_broker` build tag (T14.3) and replaces this file at
// build time when the tag is set.
//
// This file exists only as a placeholder; users who run
// `go build ./...` without the tag get a "not yet built" message
// rather than a "function main is undeclared" compile error.
package main

import "fmt"

func main() {
	fmt.Println("mqtt-aggregator: build with -tags with_mqtt_broker to run the example")
}
