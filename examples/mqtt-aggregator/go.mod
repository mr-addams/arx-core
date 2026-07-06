// mqtt-aggregator example — an end-to-end MQTT sensor-aggregation pipeline
// built purely on arx-core/pkg/* primitives (Flow 008). The example wires an
// embedded MQTT broker (Decision 20) to a per-topic codec decode chain plus an
// example-owned classifier, then fans the classified events out across four
// typed MQTT sinks on the same broker. See README.md for the full picture.
//
// The example's own go.mod exists to keep its dependency closure minimal
// (no transitive arx-core deps that this example does not use) and to keep
// the broker tag (`with_mqtt_broker`) opt-in. The replace directive pins
// the example to the arx-core checkout in the parent directory, matching
// the pattern established by examples/logaggregator/go.mod.
module arx-core/examples/mqtt-aggregator

go 1.26

require (
	github.com/eclipse/paho.golang v0.23.0
	github.com/mr-addams/arx-core v0.0.0-00010101000000-000000000000
)

require (
	github.com/gorilla/websocket v1.5.3 // indirect
	github.com/mochi-mqtt/server/v2 v2.7.9 // indirect
	github.com/rs/xid v1.4.0 // indirect
	golang.org/x/net v0.55.0 // indirect
)

replace github.com/mr-addams/arx-core => ../..
