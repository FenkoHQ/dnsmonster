/* {{{ Copyright (C) 2022 Ali Mosajjal
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>. }}} */

package output

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	mkdns "github.com/miekg/dns"
	"github.com/mosajjal/dnsmonster/internal/util"
	metrics "github.com/rcrowley/go-metrics"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

type clickhouseConfig struct {
	ClickhouseAddress           []string      `long:"clickhouseaddress"           ini-name:"clickhouseaddress"           env:"DNSMONSTER_CLICKHOUSEADDRESS"           default:"localhost:9000"                                          description:"Address of the clickhouse database to save the results. multiple values can be provided."`
	ClickhouseUsername          string        `long:"clickhouseusername"          ini-name:"clickhouseusername"          env:"DNSMONSTER_CLICKHOUSEUSERNAME"          default:""                                                        description:"Username to connect to the clickhouse database"`
	ClickhousePassword          string        `long:"clickhousepassword"          ini-name:"clickhousepassword"          env:"DNSMONSTER_CLICKHOUSEPASSWORD"          default:""                                                        description:"Password to connect to the clickhouse database"`
	ClickhouseDatabase          string        `long:"clickhousedatabase"          ini-name:"clickhousedatabase"          env:"DNSMONSTER_CLICKHOUSEDATABASE"          default:"default"                                                 description:"Database to connect to the clickhouse database"`
	ClickhouseTable             string        `long:"clickhousetable"             ini-name:"clickhousetable"             env:"DNSMONSTER_CLICKHOUSETABLE"             default:"DNS_LOG"                                                 description:"Table which data will be stored on clickhouse database"`
	ClickhouseDelay             time.Duration `long:"clickhousedelay"             ini-name:"clickhousedelay"             env:"DNSMONSTER_CLICKHOUSEDELAY"             default:"0s"                                                      description:"Interval between sending results to ClickHouse. If non-0, Batch size is ignored and batch delay is used"`
	ClickhouseCompress          uint8         `long:"clickhousecompress"          ini-name:"clickhousecompress"          env:"DNSMONSTER_CLICKHOUSECOMPRESS"          description:"Clickhouse connection LZ4 compression level, 0 means no compression"`
	ClickhouseDebug             bool          `long:"clickhousedebug"             ini-name:"clickhousedebug"             env:"DNSMONSTER_CLICKHOUSEDEBUG"             description:"Debug Clickhouse connection"`
	ClickhouseSecure            bool          `long:"clickhousesecure"            ini-name:"clickhousesecure"            env:"DNSMONSTER_CLICKHOUSESECURE"            description:"Use TLS for Clickhouse connection"`
	ClickhouseSaveFullQuery     bool          `long:"clickhousesavefullquery"     ini-name:"clickhousesavefullquery"     env:"DNSMONSTER_CLICKHOUSESAVEFULLQUERY"     description:"Save full packet query and response in JSON format."`
	ClickhouseUseDNSTapIdentity bool          `long:"clickhouseusednstapidentity" ini-name:"clickhouseusednstapidentity" env:"DNSMONSTER_CLICKHOUSEUSEDNSTAPIDENTITY" description:"Use DNSTap identity field instead of ServerName for the identity field in ClickHouse"`
	ClickhouseOutputType        uint          `long:"clickhouseoutputtype"        ini-name:"clickhouseoutputtype"        env:"DNSMONSTER_CLICKHOUSEOUTPUTTYPE"        default:"0"                                                       description:"What should be written to clickhouse. options:\n;\t0: Disable Output\n;\t1: Enable Output without any filters\n;\t2: Enable Output and apply skipdomains logic\n;\t3: Enable Output and apply allowdomains logic\n;\t4: Enable Output and apply both skip and allow domains logic"    choice:"0" choice:"1" choice:"2" choice:"3" choice:"4"`
	ClickhouseBatchSize         uint          `long:"clickhousebatchsize"         ini-name:"clickhousebatchsize"         env:"DNSMONSTER_CLICKHOUSEBATCHSIZE"         default:"100000"                                                  description:"Minimum capacity of the cache array used to send data to clickhouse. Set close to the queries per second received to prevent allocations"`
	ClickhouseWorkers           uint          `long:"clickhouseworkers"           ini-name:"clickhouseworkers"           env:"DNSMONSTER_CLICKHOUSEWORKERS"           default:"1"                                                       description:"Number of Clickhouse output Workers"`
	ClickhouseWorkerChannelSize uint          `long:"clickhouseworkerchannelsize" ini-name:"clickhouseworkerchannelsize" env:"DNSMONSTER_CLICKHOUSEWORKERCHANNELSIZE" default:"100000"                                                  description:"Channel Size for each Clickhouse Worker"`
	outputChannel               chan util.DNSResult
	outputMarshaller            util.OutputMarshaller
	closeChannel                chan bool
}

// init function runs at import time
func init() {
	c := clickhouseConfig{}
	if _, err := util.GlobalParser.AddGroup("clickhouse_output", "ClickHouse Output", &c); err != nil {
		log.Fatalf("error adding output Module")
	}
	util.GlobalDispatchList = append(util.GlobalDispatchList, &c)
}

// Initialize function should not block. otherwise the dispatcher will get stuck
func (chConfig *clickhouseConfig) Initialize(ctx context.Context) error {
	var err error
	chConfig.outputMarshaller, _, err = util.OutputFormatToMarshaller("json", "")
	if err != nil {
		log.Warnf("Could not initialize output marshaller, removing output: %s", err)
		return err
	}

	if chConfig.ClickhouseOutputType > 0 && chConfig.ClickhouseOutputType < 5 {
		log.Info("Creating Clickhouse Output Channel")
		chConfig.outputChannel = newOutputChannel()
		chConfig.closeChannel = make(chan bool)
		go chConfig.Output(ctx)
	} else {
		// we will catch this error in the dispatch loop and remove any output from the registry if they don't have the correct output type
		return errors.New("no output")
	}

	if chConfig.ClickhouseCompress > 9 {
		log.Warnf("invalid compression level provided. Things might break")
	}

	return nil
}

func (chConfig clickhouseConfig) Close() {
	// todo: implement this
	<-chConfig.closeChannel
}

func (chConfig clickhouseConfig) OutputChannel() chan util.DNSResult {
	return chConfig.outputChannel
}

// clickhouseRetryDelay is the pause between two connection attempts.
const clickhouseRetryDelay = 5 * time.Second

// clickhouseColumns is the DNS_LOG schema from clickhouse/tables.sql.
// clickhouseRow must yield one value per column, in this order.
var clickhouseColumns = []string{
	"PacketTime DateTime64",
	"IndexTime DateTime64",
	"Server LowCardinality(String)",
	"IPVersion UInt8",
	"SrcIP IPv6",
	"DstIP IPv6",
	"Protocol FixedString(3)",
	"QR UInt8",
	"OpCode UInt8",
	"Class UInt16",
	"Type UInt16",
	"Edns0Present UInt8",
	"DoBit UInt8",
	"FullQuery String",
	"ResponseCode UInt8",
	"Question String CODEC(ZSTD(1))",
	"Size UInt16",
}

func (chConfig clickhouseConfig) connectClickhouseRetry(ctx context.Context) (driver.Conn, driver.Batch) {
	tick := time.NewTicker(clickhouseRetryDelay)
	defer tick.Stop()

	tableCreated := false
	for {
		c, b, err := chConfig.connectClickhouse(ctx)
		if err == nil {
			return c, b
		}

		log.Errorf("Error connecting to Clickhouse: %s", err)

		// The connection may be fine and only the table missing. Create it
		// once, then retry right away.
		if c != nil && !tableCreated {
			createErr := chConfig.createTableIfNotExists(ctx, c)
			closeClickhouse(c)

			if createErr == nil {
				tableCreated = true
				continue
			}
			log.Errorf("Failed to create table: %v", createErr)
		}

		// Error getting connection, wait the timer or check if we are exiting
		select {
		case <-tick.C:
			continue
		case <-ctx.Done():
			log.Info("Context cancelled, stopping ClickHouse connection retry")
			return nil, nil
		}
	}
}

// closeClickhouse releases a connection that is no longer needed. A failure
// here loses nothing, so it is only logged.
func closeClickhouse(conn driver.Conn) {
	if err := conn.Close(); err != nil {
		log.Debugf("Error closing Clickhouse connection: %v", err)
	}
}

func (chConfig clickhouseConfig) createTableIfNotExists(ctx context.Context, conn driver.Conn) error {
	createTableSQL := fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			%s
		) ENGINE = MergeTree()
		PARTITION BY toYYYYMMDD(PacketTime)
		ORDER BY (toStartOfHour(PacketTime), Server, reverse(Question), toUnixTimestamp(PacketTime))
		SAMPLE BY toUnixTimestamp(PacketTime)
		TTL toDate(PacketTime) + INTERVAL 30 DAY
	`, chConfig.ClickhouseTable, strings.Join(clickhouseColumns, ",\n\t\t\t"))

	err := conn.Exec(ctx, createTableSQL)
	if err != nil {
		return fmt.Errorf("failed to create table: %w", err)
	}
	log.Infof("Created table %s. Apply clickhouse/tables.sql for the aggregation views", chConfig.ClickhouseTable)
	return nil
}

func (chConfig clickhouseConfig) connectClickhouse(ctx context.Context) (driver.Conn, driver.Batch, error) {
	compressOption := clickhouse.Compression{Method: clickhouse.CompressionNone, Level: 0}
	if chConfig.ClickhouseCompress > 0 {
		compressOption = clickhouse.Compression{Method: clickhouse.CompressionLZ4, Level: int(chConfig.ClickhouseCompress)}
	}

	// #nosec G402 -- verification is only skipped when --skipTLSVerification asks for it
	tlsOption := &tls.Config{InsecureSkipVerify: util.GeneralFlags.SkipTLSVerification}
	if !chConfig.ClickhouseSecure {
		tlsOption = nil
	}

	connection, err := clickhouse.Open(&clickhouse.Options{
		Addr: chConfig.ClickhouseAddress,
		Auth: clickhouse.Auth{
			Database: chConfig.ClickhouseDatabase,
			Username: chConfig.ClickhouseUsername,
			Password: chConfig.ClickhousePassword,
		},
		DialTimeout:     time.Second * 2,
		MaxOpenConns:    32,
		MaxIdleConns:    16,
		ConnMaxLifetime: time.Hour,
		TLS:             tlsOption,
		//lint:ignore SA1019 --clickhouseDebug is documented as the driver's stdout debug log
		Debug:       chConfig.ClickhouseDebug,
		Compression: &compressOption,
	})
	if err != nil {
		log.Error(err)
		return connection, nil, err
	}

	batch, err := chConfig.prepareBatch(ctx, connection)
	return connection, batch, err
}

// prepareBatch opens an INSERT. The driver aborts a batch as soon as its
// context is cancelled, so the batch gets one that outlives ctx. Otherwise the
// rows still held at shutdown could never be sent.
func (chConfig clickhouseConfig) prepareBatch(ctx context.Context, conn driver.Conn) (driver.Batch, error) {
	return conn.PrepareBatch(context.WithoutCancel(ctx), fmt.Sprintf("INSERT INTO %v", chConfig.ClickhouseTable))
}

/*
Output function brings up the workers. the data from the dispatched output channel will reach this function
Essentially, the function is responsible to hold an available connection ready by calling another goroutine,
maintain the incoming data batch and try to INSERT them as quick as possible into the Clickhouse table
the table structure of Clickhouse is hardcoded into the code so before outputting to Clickhouse, the user
needs to make sure that there is proper Database connection and table are present. Refer to the project's
clickhouse folder for the file tables.sql
*/
func (chConfig clickhouseConfig) Output(ctx context.Context) {
	defer close(chConfig.closeChannel)
	g, gCtx := errgroup.WithContext(ctx)
	for i := 0; i < util.SafeUintToInt(chConfig.ClickhouseWorkers); i++ {
		g.Go(func() error { return chConfig.clickhouseOutputWorker(gCtx) })
	}
	if err := g.Wait(); err != nil {
		log.Errorf("ClickHouse worker error: %v", err)
	}
}

// clickhouseRow maps one DNS question to the columns of clickhouseColumns.
func (chConfig clickhouseConfig) clickhouseRow(data util.DNSResult, dnsQuery mkdns.Question) []any {
	fullQuery := ""
	if chConfig.ClickhouseSaveFullQuery {
		fullQuery = string(chConfig.outputMarshaller.Marshal(data))
	}

	QR := uint8(0)
	if data.DNS.Response {
		QR = 1
	}

	edns, doBit := uint8(0), uint8(0)
	if edns0 := data.DNS.IsEdns0(); edns0 != nil {
		edns = 1
		if edns0.Do() {
			doBit = 1
		}
	}

	// Choose identity field based on configuration
	identityField := util.GeneralFlags.ServerName
	if chConfig.ClickhouseUseDNSTapIdentity {
		identityField = data.Identity
	}

	return []any{
		data.Timestamp,
		time.Now(),
		identityField,
		data.IPVersion,
		data.SrcIP.To16(),
		data.DstIP.To16(),
		data.Protocol,
		QR,
		util.SafeIntToUint8(data.DNS.Opcode),
		uint16(dnsQuery.Qclass),
		uint16(dnsQuery.Qtype),
		edns,
		doBit,
		fullQuery,
		util.SafeIntToUint8(data.DNS.Rcode),
		dnsQuery.Name,
		data.PacketLength,
	}
}

// clickhouseWriter owns one connection and the batch being filled on it.
//
//	outputChannel -> add() -> batch -> flush() -> ClickHouse
//	                            ^ a new batch replaces each one sent
type clickhouseWriter struct {
	config clickhouseConfig
	conn   driver.Conn
	batch  driver.Batch

	sentToOutput metrics.Counter
	skipped      metrics.Counter
	failed       metrics.Counter
}

// add appends every question of a result to the current batch.
func (w *clickhouseWriter) add(data util.DNSResult) {
	for _, dnsQuery := range data.DNS.Question {
		if util.CheckIfWeSkip(w.config.ClickhouseOutputType, dnsQuery.Name) {
			w.skipped.Inc(1)
			continue
		}
		w.sentToOutput.Inc(1)

		if err := w.batch.Append(w.config.clickhouseRow(data, dnsQuery)...); err != nil {
			log.Warnf("Error while appending to batch: %v", err)
			w.failed.Inc(1)
		}
	}
}

// flush sends the batch and counts its rows as failed if ClickHouse rejects
// them.
func (w *clickhouseWriter) flush() {
	rows := w.batch.Rows()

	if err := w.batch.Send(); err != nil {
		log.Warnf("Error while executing batch: %v", err)
		w.failed.Inc(int64(rows))
	}
}

// rotate sends the batch and opens the next one, reconnecting if ClickHouse
// went away. It returns an error only when ctx ends before a batch is ready.
func (w *clickhouseWriter) rotate(ctx context.Context) error {
	w.flush()

	batch, err := w.config.prepareBatch(ctx, w.conn)
	if err == nil {
		w.batch = batch
		return nil
	}

	log.Warnf("Error while preparing batch, reconnecting: %v", err)
	closeClickhouse(w.conn)

	w.conn, w.batch = w.config.connectClickhouseRetry(ctx)
	if w.conn == nil {
		return ctx.Err()
	}
	return nil
}

// drain empties whatever the dispatcher queued before shutdown, so the final
// flush includes it.
func (w *clickhouseWriter) drain() {
	for {
		select {
		case data, ok := <-w.config.outputChannel:
			if !ok {
				return
			}
			w.add(data)
		default:
			return
		}
	}
}

func (chConfig clickhouseConfig) clickhouseOutputWorker(ctx context.Context) error {
	conn, batch := chConfig.connectClickhouseRetry(ctx)
	// shutdown started before ClickHouse was reachable
	if conn == nil {
		return nil
	}

	w := clickhouseWriter{
		config:       chConfig,
		conn:         conn,
		batch:        batch,
		sentToOutput: metrics.GetOrRegisterCounter("clickhouseSentToOutput", metrics.DefaultRegistry),
		skipped:      metrics.GetOrRegisterCounter("clickhouseSkipped", metrics.DefaultRegistry),
		failed:       metrics.GetOrRegisterCounter("clickhouseFailed", metrics.DefaultRegistry),
	}

	// A non-zero delay flushes on a timer and ignores the batch size.
	var flushTimer <-chan time.Time
	flushBySize := chConfig.ClickhouseDelay == 0
	if !flushBySize {
		ticker := time.NewTicker(chConfig.ClickhouseDelay)
		defer ticker.Stop()
		flushTimer = ticker.C
	}

	for {
		select {
		case data := <-chConfig.outputChannel:
			w.add(data)

			if !flushBySize || w.batch.Rows() < util.SafeUintToInt(chConfig.ClickhouseBatchSize) {
				continue
			}
			if err := w.rotate(ctx); err != nil {
				return nil
			}
		case <-flushTimer:
			if err := w.rotate(ctx); err != nil {
				return nil
			}
		case <-ctx.Done():
			w.drain()
			w.flush()
			closeClickhouse(w.conn)
			return nil
		}
	}
}

// var _ = clickhouseConfig{}.initializeFlags()
// vim: foldmethod=marker
