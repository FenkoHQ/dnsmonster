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

package capture

import (
	"context"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/mosajjal/dnsmonster/internal/util"
	"github.com/rcrowley/go-metrics"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

// ratioSampler implements --sampleRatio keep:outOf by keeping the first
// `keep` packets of every `outOf`, e.g. 1:100 keeps packets 0, 100, 200...
type ratioSampler struct {
	keep     int
	outOf    int
	position int // index of the next packet within the current window
}

// skip reports whether the next packet falls outside the sample.
func (s *ratioSampler) skip() bool {
	if s.keep == s.outOf { // sampling is off, e.g. the default 1:1
		return false
	}

	position := s.position
	s.position = (s.position + 1) % s.outOf

	return position >= s.keep
}

func (config *captureConfig) StartNonDNSTap(ctx context.Context) error {
	packetsCaptured := metrics.GetOrRegisterGauge("packetsCaptured", metrics.DefaultRegistry)
	packetsDropped := metrics.GetOrRegisterGauge("packetsDropped", metrics.DefaultRegistry)
	packetsDuplicate := metrics.GetOrRegisterCounter("packetsDuplicate", metrics.DefaultRegistry)
	packetsOverRatio := metrics.GetOrRegisterCounter("packetsOverRatio", metrics.DefaultRegistry)
	packetLossPercent := metrics.GetOrRegisterGaugeFloat64("packetLossPercent", metrics.DefaultRegistry)

	var myHandler genericPacketHandler

	if config.DevName != "" && !config.UseAfpacket {
		var err error
		myHandler, err = initializeLivePcap(config.DevName, config.Filter)
		if err != nil {
			log.Fatalf("Failed to initialize live pcap: %v", err)
		}
		log.Info("Waiting for packets")

	} else if config.DevName != "" && config.UseAfpacket {
		myHandler = config.initializeLiveAFpacket(config.DevName, config.Filter)
		log.Info("Waiting for packets using AFpacket")

	} else {
		myHandler = initializeOfflineCapture(config.PcapFile, config.Filter)
		log.Info("Reading off Pcap file")
	}

	if myHandler == nil {
		log.Fatal("Unable to initialize packet handler")
	}

	// sources that do not report their framing are Ethernet
	var linkType layers.LinkType
	if source, ok := myHandler.(linkTyper); ok {
		linkType = source.LinkType()
	}

	defer myHandler.Close() // closes the packet handler and/or capture files. there might be a duplicate of this in pcapfile

	// Set up various tickers for different tasks
	captureStatsTicker := time.NewTicker(util.GeneralFlags.CaptureStatsDelay)

	sampling := ratioSampler{keep: config.ratioA, outOf: config.ratioB}

	// updating the metrics in a separate goroutine

	g, gCtx := errgroup.WithContext(ctx)
	g.Go(func() error {
		for {
			select {
			case <-captureStatsTicker.C:
				packets, drop, err := myHandler.Stat()
				if err != nil {
					log.Warnf("Error reading stats: %s", err)
					continue
				}

				packetsCaptured.Update(util.SafeUintToInt64(packets))
				packetsDropped.Update(util.SafeUintToInt64(drop))

				if packetsCaptured.Value() > 0 {
					packetLossPercent.Update(float64(packetsDropped.Value()) * 100.0 / float64(packetsCaptured.Value()))
				}
			case <-gCtx.Done():
				return nil
			}
		}
	})

	// blocking loop to capture packets and send them to processing channel
	// todo: should this be blocking or have a gCtx.Done() listener somewhere
	for {
		data, ci, err := myHandler.ReadPacketData() // todo: ZeroCopyReadPacketData is slower than ReadPacketData. need to investigate why
		if data == nil || err != nil {
			log.Info("PacketSource returned nil, exiting (Possible end of pcap file?). Sleeping for a few seconds waiting for processing to finish")
			time.Sleep(time.Second * 2)
			//todo: commence clean exit from errorgroup
			util.GlobalCancel()
			config.cleanExit(ctx)
			return nil
		}

		// ratio checks
		skipForRatio := sampling.skip()
		if skipForRatio {
			packetsOverRatio.Inc(1)
		}

		// dedup checks
		skipForDudup := false
		if config.Dedup {
			hash := FNV1A(data)
			config.dedupMu.RLock()
			_, ok := config.dedupHashTable[hash] // check for existence
			config.dedupMu.RUnlock()
			if !ok {
				config.dedupMu.Lock()
				config.dedupHashTable[hash] = true
				config.dedupMu.Unlock()
			} else {
				skipForDudup = true
				packetsDuplicate.Inc(1)
			}
		}

		if !skipForRatio && !skipForDudup {
			config.processingChannel <- &rawPacketBytes{data, ci, linkType}
		}

	}
}

// vim: foldmethod=marker
