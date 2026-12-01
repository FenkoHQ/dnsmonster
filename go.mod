module github.com/mosajjal/dnsmonster

go 1.26.3

require (
	github.com/ClickHouse/clickhouse-go/v2 v2.51.0
	github.com/arthurkiller/rollingwriter v1.1.3
	github.com/deathowl/go-metrics-prometheus v0.0.0-20221009205350-f2a1482ba35b
	github.com/golang-collections/collections v0.0.0-20130729185459-604e922904d3
	// held at v1.7: v1.8.1 segfaults compiling a capture filter on libpcap 1.10.1
	github.com/gopacket/gopacket v1.7.2
	github.com/hashicorp/go-syslog v1.0.1
	github.com/influxdata/influxdb-client-go/v2 v2.14.0
	github.com/jackc/pgx/v5 v5.13.0
	github.com/nats-io/nats.go v1.56.0
	github.com/packetcap/go-pcap v0.0.0-20261110160920-168b7b0b80e8
	github.com/parquet-go/parquet-go v0.33.0
	github.com/prometheus/client_golang v1.25.0
	github.com/rcrowley/go-metrics v0.0.0-20250401214520-65e299d6c5c9
	github.com/syntaqx/go-metrics-datadog v0.1.4
	golang.org/x/sync v0.25.0
)

require (
	github.com/ClickHouse/ch-go v0.76.0 // indirect
	github.com/DataDog/datadog-go v4.8.3+incompatible // indirect
	github.com/Microsoft/go-winio v0.6.4 // indirect
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/apapsch/go-jsonmerge/v2 v2.0.0 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/bytedance/gopkg v0.1.4 // indirect
	github.com/bytedance/sonic/loader v0.5.3 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/cloudwego/base64x v0.1.7 // indirect
	github.com/farsightsec/golang-framestream v0.3.0 // indirect
	github.com/felixge/fgprof v0.9.5 // indirect
	github.com/fortytw2/leaktest v1.3.0 // indirect
	github.com/go-faster/city v1.0.1 // indirect
	github.com/go-faster/errors v0.8.0 // indirect
	github.com/google/pprof v0.0.0-20261118010117-084b33a85f63 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/influxdata/line-protocol v0.0.0-20210922203350-b1ad95c89adf // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/josharian/intern v1.0.0 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/nats-io/nkeys v0.4.17 // indirect
	github.com/nats-io/nuid v1.0.1 // indirect
	github.com/oapi-codegen/runtime v1.9.1 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	github.com/parquet-go/bitpack v1.1.1 // indirect
	github.com/parquet-go/jsonlite v1.5.7 // indirect
	github.com/paulmach/orb v0.14.0 // indirect
	github.com/pierrec/lz4/v4 v4.1.34 // indirect
	github.com/prometheus/client_model v0.6.3 // indirect
	github.com/prometheus/common v0.74.0 // indirect
	github.com/prometheus/procfs v0.23.0 // indirect
	github.com/robfig/cron v1.2.0 // indirect
	github.com/segmentio/asm v1.2.1 // indirect
	github.com/shopspring/decimal v1.6.0 // indirect
	github.com/twitchyliquid64/golang-asm v0.15.1 // indirect
	github.com/twpayne/go-geom v1.7.0 // indirect
	go.opentelemetry.io/otel v1.47.0 // indirect
	go.opentelemetry.io/otel/trace v1.47.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/arch v0.33.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

require (
	github.com/bytedance/sonic v1.15.5
	github.com/dnstap/golang-dnstap v0.4.0
	github.com/jessevdk/go-flags v1.6.1
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/mailru/easyjson v0.9.2 // indirect
	github.com/miekg/dns v1.1.73
	github.com/mosajjal/Go-Splunk-HTTP/splunk/v2 v2.0.7
	github.com/olivere/elastic v6.2.37+incompatible
	github.com/pkg/errors v0.9.1 // indirect
	github.com/pkg/profile v1.7.0
	github.com/rogpeppe/fastuuid v1.2.0
	github.com/segmentio/kafka-go v0.4.51
	github.com/sirupsen/logrus v1.10.2
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0 // indirect
	google.golang.org/protobuf v1.36.12
)
