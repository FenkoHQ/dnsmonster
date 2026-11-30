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
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v4"
	"github.com/jackc/pgx/v4/pgxpool"
	metrics "github.com/rcrowley/go-metrics"

	"github.com/mosajjal/dnsmonster/internal/util"
	log "github.com/sirupsen/logrus"
)

type psqlConfig struct {
	PsqlOutputType    uint          `long:"psqloutputtype"          ini-name:"psqloutputtype"          env:"DNSMONSTER_PSQLOUTPUTTYPE"          default:"0"                                                       description:"What should be written to Microsoft Psql. options:\n;\t0: Disable Output\n;\t1: Enable Output without any filters\n;\t2: Enable Output and apply skipdomains logic\n;\t3: Enable Output and apply allowdomains logic\n;\t4: Enable Output and apply both skip and allow domains logic" choice:"0" choice:"1" choice:"2" choice:"3" choice:"4"`
	PsqlEndpoint      string        `long:"psqlendpoint"            ini-name:"psqlendpoint"            env:"DNSMONSTER_PSQLOUTPUTENDPOINT"      default:""                                                        description:"Psql endpoint used. must be in uri format. example: postgres://username:password@hostname:port/database?sslmode=disable"`
	PsqlTable         string        `long:"psqltable"               ini-name:"psqltable"               env:"DNSMONSTER_PSQLTABLE"               default:"DNS_LOG"                                                 description:"Psql table which data will be stored on database"`
	PsqlWorkers       uint          `long:"psqlworkers"             ini-name:"psqlworkers"             env:"DNSMONSTER_PSQLWORKERS"             default:"1"                                                       description:"Number of PSQL workers"`
	PsqlBatchSize     uint          `long:"psqlbatchsize"           ini-name:"psqlbatchsize"           env:"DNSMONSTER_PSQLBATCHSIZE"           default:"1"                                                       description:"Psql Batch Size"`
	PsqlBatchDelay    time.Duration `long:"psqlbatchdelay"          ini-name:"psqlbatchdelay"          env:"DNSMONSTER_PSQLBATCHDELAY"          default:"0s"                                                      description:"Interval between sending results to Psql if Batch size is not filled. Any value larger than zero takes precedence over Batch Size"`
	PsqlBatchTimeout  time.Duration `long:"psqlbatchtimeout"        ini-name:"psqlbatchtimeout"        env:"DNSMONSTER_PSQLBATCHTIMEOUT"        default:"5s"                                                      description:"Timeout for any INSERT operation before we consider them failed"`
	PsqlSaveFullQuery bool          `long:"psqlsavefullquery"       ini-name:"psqlsavefullquery"       env:"DNSMONSTER_PSQLSAVEFULLQUERY"       description:"Save full packet query and response in JSON format."`
	outputChannel     chan util.DNSResult
	outputMarshaller  util.OutputMarshaller
	closeChannel      chan bool
}

func init() {
	c := psqlConfig{}
	if _, err := util.GlobalParser.AddGroup("psql_output", "PSQL Output", &c); err != nil {
		log.Fatalf("error adding output Module")
	}
	util.GlobalDispatchList = append(util.GlobalDispatchList, &c)
}

// initialize function should not block. otherwise the dispatcher will get stuck
func (psqConf *psqlConfig) Initialize(ctx context.Context) error {
	var err error
	psqConf.outputMarshaller, _, err = util.OutputFormatToMarshaller("json", "")
	if err != nil {
		log.Warnf("Could not initialize output marshaller, removing output: %s", err)
		return err
	}

	if psqConf.PsqlOutputType > 0 && psqConf.PsqlOutputType < 5 {
		log.Info("Creating Psql Output Channel")
		psqConf.outputChannel = newOutputChannel()
		psqConf.closeChannel = make(chan bool)
		go psqConf.Output(ctx)
	} else {
		// we will catch this error in the dispatch loop and remove any output from the registry if they don't have the correct output type
		return errors.New("no output")
	}
	return nil
}

func (psqConf psqlConfig) Close() {
	// todo: implement this
	<-psqConf.closeChannel
}

func (psqConf psqlConfig) OutputChannel() chan util.DNSResult {
	return psqConf.outputChannel
}

func (psqConf psqlConfig) connectPsql(ctx context.Context) *pgxpool.Pool {
	c, err := pgxpool.Connect(ctx, psqConf.PsqlEndpoint)
	if err != nil {
		log.Errorf("Failed to connect to PostgreSQL: %v", err)
		return nil
	}
	err = c.Ping(ctx)
	if err != nil {
		log.Errorf("Failed to ping PostgreSQL: %v", err)
		c.Close()
		return nil
	}

	_, err = c.Exec(ctx,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %v (PacketTime timestamp, IndexTime timestamp,
				Server text, IPVersion integer, SrcIP inet, DstIP inet, Protocol char(3),
				QR smallint, OpCode smallint, Class smallint, Type integer, Edns0Present smallint,
				DoBit smallint, FullQuery text, ResponseCode smallint, Question text, Size smallint);`, psqConf.PsqlTable),
	)
	if err != nil {
		log.Error(err.Error())
	}

	return c
}

func (psqConf psqlConfig) Output(ctx context.Context) {
	defer close(psqConf.closeChannel)
	var wg sync.WaitGroup
	for i := 0; i < util.SafeUintToInt(psqConf.PsqlWorkers); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			psqConf.OutputWorker(ctx)
		}()
	}
	wg.Wait()
}

// psqlRetryDelay is the pause between two connection attempts.
const psqlRetryDelay = 5 * time.Second

// connectPsqlRetry keeps trying until PostgreSQL answers. It returns nil only
// when ctx ends first.
func (psqConf psqlConfig) connectPsqlRetry(ctx context.Context) *pgxpool.Pool {
	tick := time.NewTicker(psqlRetryDelay)
	defer tick.Stop()

	for {
		if conn := psqConf.connectPsql(ctx); conn != nil {
			return conn
		}

		select {
		case <-tick.C:
		case <-ctx.Done():
			return nil
		}
	}
}

func (psqConf psqlConfig) OutputWorker(ctx context.Context) {
	psqlSkipped := metrics.GetOrRegisterCounter("psqlSkipped", metrics.DefaultRegistry)
	psqlSentToOutput := metrics.GetOrRegisterCounter("psqlSentToOutput", metrics.DefaultRegistry)
	psqlFailed := metrics.GetOrRegisterCounter("psqlFailed", metrics.DefaultRegistry)

	conn := psqConf.connectPsqlRetry(ctx)
	// shutdown started before PostgreSQL was reachable
	if conn == nil {
		return
	}
	defer conn.Close()

	// A non-zero delay flushes on a timer and ignores the batch size.
	var flushTimer <-chan time.Time
	flushBySize := psqConf.PsqlBatchDelay == 0
	if !flushBySize {
		ticker := time.NewTicker(psqConf.PsqlBatchDelay)
		defer ticker.Stop()
		flushTimer = ticker.C
	}

	batch := new(pgx.Batch)
	insertQuery := fmt.Sprintf(`INSERT INTO %v(
		PacketTime, IndexTime, Server, IPVersion, SrcIP ,DstIP, Protocol, QR, OpCode,
		Class, Type, Edns0Present, DoBit, FullQuery, ResponseCode, Question, Size)
		VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17);`, psqConf.PsqlTable)

	// send writes the queued rows and starts the next batch
	send := func() {
		rows := batch.Len()
		if rows == 0 {
			return
		}

		// Each batch gets its own deadline. It ignores the cancellation of
		// ctx so the last batch still goes out during shutdown.
		sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), psqConf.PsqlBatchTimeout)
		defer cancel()

		br := conn.SendBatch(sendCtx, batch)
		_, execErr := br.Exec()
		// Close hands the connection back to the pool
		err := errors.Join(execErr, br.Close())

		if err != nil {
			log.Errorf("Error while executing batch: %v", err)
			psqlFailed.Inc(int64(rows))
		} else {
			psqlSentToOutput.Inc(int64(rows))
		}
		batch = new(pgx.Batch)
	}

	for {
		select {
		case data := <-psqConf.outputChannel:
			for _, dnsQuery := range data.DNS.Question {
				if util.CheckIfWeSkip(psqConf.PsqlOutputType, dnsQuery.Name) {
					psqlSkipped.Inc(1)
					continue
				}

				fullQuery := ""
				if psqConf.PsqlSaveFullQuery {
					fullQuery = string(psqConf.outputMarshaller.Marshal(data))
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

				batch.Queue(insertQuery,
					data.Timestamp,
					time.Now(),
					util.GeneralFlags.ServerName,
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
				)

				if flushBySize && batch.Len() >= util.SafeUintToInt(psqConf.PsqlBatchSize) {
					send()
				}
			}
		case <-flushTimer:
			send()
		case <-ctx.Done():
			send()
			return
		}
	}
}

// This will allow an instance to be spawned at import time
// var _ = psqlConfig{}.initializeFlags()
// vim: foldmethod=marker
