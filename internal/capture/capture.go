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

// Package capture provides the configuration and all the modules for capturing input
// and converting them to a dns result type. Like output, capture tries to leverage
// common behaviour of inputs and design an interface around it, but unlike the output module
// it does not have configuration granulaity based on each module.
package capture

import (
	"container/list"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/tcpassembly/tcpreader"
	"github.com/mosajjal/dnsmonster/internal/util"
)

type captureConfig struct {
	DevName                    string        `long:"devname"                    ini-name:"devname"                    env:"DNSMONSTER_DEVNAME"                    default:""                                                                                                  description:"Device used to capture"`
	PcapFile                   string        `long:"pcapfile"                   ini-name:"pcapfile"                   env:"DNSMONSTER_PCAPFILE"                   default:""                                                                                                  description:"Pcap filename to run"`
	DnstapSocket               string        `long:"dnstapsocket"               ini-name:"dnstapsocket"               env:"DNSMONSTER_DNSTAPSOCKET"               default:""                                                                                                  description:"dnstap socket path. Example: unix:///tmp/dnstap.sock, tcp://127.0.0.1:8080"`
	Port                       uint          `long:"port"                       ini-name:"port"                       env:"DNSMONSTER_PORT"                       default:"53"                                                                                                description:"Port selected to filter packets"`
	SampleRatio                string        `long:"sampleratio"                ini-name:"sampleratio"                env:"DNSMONSTER_SAMPLERATIO"                default:"1:1"                                                                                               description:"Capture Sampling by a:b. eg sampleRatio of 1:100 will process 1 percent of the incoming packets"`
	DedupCleanupInterval       time.Duration `long:"dedupcleanupinterval"       ini-name:"dedupcleanupinterval"       env:"DNSMONSTER_DEDUPCLEANUPINTERVAL"       default:"60s"                                                                                               description:"Cleans up packet hash table used for deduplication"`
	DnstapPermission           string        `long:"dnstappermission"           ini-name:"dnstappermission"           env:"DNSMONSTER_DNSTAPPERMISSION"           default:"755"                                                                                               description:"Set the dnstap socket permission, only applicable when unix:// is used"`
	PacketHandlerCount         uint          `long:"packethandlercount"         ini-name:"packethandlercount"         env:"DNSMONSTER_PACKETHANDLERCOUNT"         default:"2"                                                                                                 description:"Number of routines used to handle received packets"`
	TCPAssemblyChannelSize     uint          `long:"tcpassemblychannelsize"     ini-name:"tcpassemblychannelsize"     env:"DNSMONSTER_TCPASSEMBLYCHANNELSIZE"     default:"10000"                                                                                             description:"Size of the tcp assembler"`
	TCPResultChannelSize       uint          `long:"tcpresultchannelsize"       ini-name:"tcpresultchannelsize"       env:"DNSMONSTER_TCPRESULTCHANNELSIZE"       default:"10000"                                                                                             description:"Size of the tcp result channel"`
	TCPHandlerCount            uint          `long:"tcphandlercount"            ini-name:"tcphandlercount"            env:"DNSMONSTER_TCPHANDLERCOUNT"            default:"1"                                                                                                 description:"Number of routines used to handle tcp packets"`
	DefraggerChannelSize       uint          `long:"defraggerchannelsize"       ini-name:"defraggerchannelsize"       env:"DNSMONSTER_DEFRAGGERCHANNELSIZE"       default:"10000"                                                                                             description:"Size of the channel to send packets to be defragged"`
	DefraggerChannelReturnSize uint          `long:"defraggerchannelreturnsize" ini-name:"defraggerchannelreturnsize" env:"DNSMONSTER_DEFRAGGERCHANNELRETURNSIZE" default:"10000"                                                                                             description:"Size of the channel where the defragged packets are returned"`
	PacketChannelSize          uint          `long:"packetchannelsize"          ini-name:"packetchannelsize"          env:"DNSMONSTER_PACKETCHANNELSIZE"          default:"1000"                                                                                              description:"Size of the packet handler channel"`
	AfpacketBuffersizeMb       uint          `long:"afpacketbuffersizemb"       ini-name:"afpacketbuffersizemb"       env:"DNSMONSTER_AFPACKETBUFFERSIZEMB"       default:"64"                                                                                                description:"Afpacket Buffersize in MB"`
	Filter                     string        `long:"filter"                     ini-name:"filter"                     env:"DNSMONSTER_FILTER"                     default:"((ip and (ip[9] == 6 or ip[9] == 17)) or (ip6 and (ip6[6] == 17 or ip6[6] == 6 or ip6[6] == 44)))" description:"BPF filter applied to the packet stream. If port is selected, the packets will not be defragged."`
	UseAfpacket                bool          `long:"useafpacket"                ini-name:"useafpacket"                env:"DNSMONSTER_USEAFPACKET"                description:"Use AFPacket for live captures. Supported on Linux 3.0+ only"`
	NoEthernetframe            bool          `long:"noetherframe"               ini-name:"noetherframe"               env:"DNSMONSTER_NOETHERFRAME"               description:"The PCAP capture does not contain ethernet frames"`
	Dedup                      bool          `long:"dedup"                      ini-name:"dedup"                      env:"DNSMONSTER_DEDUP"                      description:"Deduplicate incoming packets, Only supported with --devName and --pcapFile. Experimental "`
	NoPromiscuous              bool          `long:"nopromiscuous"              ini-name:"nopromiscuous"              env:"DNSMONSTER_NOPROMISCUOUS"              description:"Do not put the interface in promiscuous mode"`
	processingChannel          chan *rawPacketBytes
	ip4Defrgger                chan ipv4ToDefrag
	ip6Defrgger                chan ipv6FragmentInfo
	ip4DefrggerReturn          chan ipv4Defragged
	ip6DefrggerReturn          chan ipv6Defragged
	tcpAssembly                chan tcpPacket
	tcpReturnChannel           chan tcpData
	resultChannel              chan util.DNSResult
	ratioA                     int
	ratioB                     int
	dedupHashTable             map[uint64]bool
	dedupMu                    sync.RWMutex
}

// GlobalCaptureConfig is accessible globally
var GlobalCaptureConfig *captureConfig

// this function will run at import time, before parsing the flags
func init() {
	config := captureConfig{}
	if _, err := util.GlobalParser.AddGroup("capture", "Options specific to capture side", &config); err != nil {
		log.Fatalf("error adding capture Module")
	}
	GlobalCaptureConfig = &config

}

func (config *captureConfig) GetResultChannel() chan util.DNSResult {
	return config.resultChannel
}

func (config *captureConfig) cleanExit(ctx context.Context) {
	ctx.Done()
	log.Infof("Stopping capture...")
}

func (config *captureConfig) CheckFlagsAndStart(ctx context.Context) {
	if config.Port > 65535 {
		log.Fatal("--port must be between 1 and 65535")
	}
	if config.DevName == "" && config.PcapFile == "" && config.DnstapSocket == "" {
		log.Fatal("one of --devName, --pcapFile or --dnstapSocket is required")
	}

	if config.DevName != "" {
		if config.PcapFile != "" || config.DnstapSocket != "" {
			log.Fatal("You must set only --devName, --pcapFile or --dnstapSocket")
		}
	} else {
		if config.PcapFile != "" && config.DnstapSocket != "" {
			log.Fatal("You must set only --devName, --pcapFile or --dnstapSocket")
		}
	}

	if config.DnstapSocket != "" {
		if !strings.HasPrefix(config.DnstapSocket, "unix://") && !strings.HasPrefix(config.DnstapSocket, "tcp://") {
			log.Fatal("You must provide a unix:// or tcp:// socket for dnstap")
		}
	}
	ratioNumbers := strings.Split(config.SampleRatio, ":")
	if len(ratioNumbers) != 2 {
		log.Fatal("wrong --sampleRatio syntax")
	}
	var errA error
	var errB error
	config.ratioA, errA = strconv.Atoi(ratioNumbers[0])
	config.ratioB, errB = strconv.Atoi(ratioNumbers[1])
	if errA != nil || errB != nil || config.ratioA > config.ratioB {
		log.Fatal("wrong --sampleRatio syntax")
	}

	// set up dedup hash table
	config.dedupHashTable = make(map[uint64]bool)
	g, gCtx := errgroup.WithContext(ctx)
	if config.Dedup {
		log.Infof("Packet deduplication is enabled")

		g.Go(func() error {
			ticker := time.NewTicker(config.DedupCleanupInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					log.Infof("cleaning up dedup hash table")
					config.dedupMu.Lock()
					config.dedupHashTable = make(map[uint64]bool)
					config.dedupMu.Unlock()
				case <-gCtx.Done():
					return nil
				}
			}
		})
	}

	// NOTE: there is a race condition when resultchannel created here, and when outputs.go expects it to be available
	config.resultChannel = make(chan util.DNSResult, util.GeneralFlags.ResultChannelSize)
	config.tcpAssembly = make(chan tcpPacket, config.TCPAssemblyChannelSize)
	config.tcpReturnChannel = make(chan tcpData, config.TCPResultChannelSize)
	config.processingChannel = make(chan *rawPacketBytes, config.PacketChannelSize)
	config.ip4Defrgger = make(chan ipv4ToDefrag, config.DefraggerChannelSize)
	config.ip6Defrgger = make(chan ipv6FragmentInfo, config.DefraggerChannelSize)
	config.ip4DefrggerReturn = make(chan ipv4Defragged, config.DefraggerChannelReturnSize)
	config.ip6DefrggerReturn = make(chan ipv6Defragged, config.DefraggerChannelReturnSize)
	log.Debugln("Created defrag and assembly channels")

	// start the defrag goroutines
	for i := uint(0); i < config.TCPHandlerCount; i++ {
		g.Go(func() error {
			return tcpAssembler(gCtx, config.tcpAssembly, config.tcpReturnChannel, util.GeneralFlags.GcTime)
		})
	}
	g.Go(func() error {
		return ipv4Defragger(gCtx, config.ip4Defrgger, config.ip4DefrggerReturn, util.GeneralFlags.GcTime)
	})
	g.Go(func() error {
		return ipv6Defragger(gCtx, config.ip6Defrgger, config.ip6DefrggerReturn, util.GeneralFlags.GcTime)
	})

	// start the packet decoder goroutines
	g.Go(func() error { return config.StartPacketDecoder(gCtx) })

	// Start listening if we're not using DNSTap
	if config.DnstapSocket == "" {
		g.Go(func() error { return config.StartNonDNSTap(gCtx) })
	} else {
		// dnstap is totally different, hence only the result channel is being pushed to it
		g.Go(func() error { return config.StartDNSTap(gCtx) })
	}
	<-gCtx.Done()

}

type ipv4ToDefrag struct {
	ip        layers.IPv4
	timestamp time.Time
}

type ipv4Defragged struct {
	ip        layers.IPv4
	timestamp time.Time
}

type ipv6FragmentInfo struct {
	ip         layers.IPv6
	ipFragment layers.IPv6Fragment
	timestamp  time.Time
}

type ipv6Defragged struct {
	ip        layers.IPv6
	timestamp time.Time
}

type tcpPacket struct {
	IPVersion uint8
	tcp       layers.TCP
	timestamp time.Time
	flow      gopacket.Flow
}

type tcpData struct {
	IPVersion uint8
	data      []byte
	SrcIP     net.IP
	DstIP     net.IP
	timestamp time.Time
}

type dnsStreamFactory struct {
	tcpReturnChannel chan tcpData
	IPVersion        uint8
	currentTimestamp time.Time
	ctx              context.Context
}

type dnsStream struct {
	Net              gopacket.Flow
	reader           tcpreader.ReaderStream
	tcpReturnChannel chan tcpData
	IPVersion        uint8
	timestamp        time.Time
	factory          *dnsStreamFactory
}

// ipv6 is a struct to be used as a key.
type ipv6 struct {
	ip4 gopacket.Flow
	id  uint32
}

// fragmentList holds a container/list used to contains IP
// packets/fragments.  It stores internal counters to track the
// maximum total of byte, and the current length it has received.
// It also stores a flag to know if he has seen the last packet.
type fragmentList struct {
	List          list.List
	Highest       uint16
	Current       uint16
	FinalReceived bool
	LastSeen      time.Time
}

// IPv6Defragmenter is a struct which embedded a map of
// all fragment/packet.
type IPv6Defragmenter struct {
	sync.RWMutex
	ipFlows map[ipv6]*fragmentList
}

// Register a new Layer to detect IPv4 and IPv6 packets without an ethernet frame.
var layerTypeDetectIP = gopacket.RegisterLayerType(250, gopacket.LayerTypeMetadata{Name: "DetectIP", Decoder: nil})

type detectIP struct {
	layers.BaseLayer
	family layers.EthernetType
}

// an interface to unify different types of packet capture.
// right now, most functionality of afpacket, pcap file and libpcap
// are captured in this interface
type genericPacketHandler interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	Close()
	Stat() (uint, uint, error)
}

type rawPacketBytes struct {
	bytes []byte
	info  gopacket.CaptureInfo
	// linkType is the framing of bytes. The zero value means Ethernet.
	linkType layers.LinkType
}

// linkTyper is implemented by capture sources that know their framing, such
// as a pcap file written by `tcpdump -i any`.
type linkTyper interface {
	LinkType() layers.LinkType
}

// FNV1A is a very fast hashing function, mainly used for de-duplication
func FNV1A(input []byte) uint64 {
	var hash uint64 = 0xcbf29ce484222325
	var fnvPrime uint64 = 0x100000001b3
	for _, b := range input {
		hash ^= uint64(b)
		hash *= fnvPrime
	}
	return hash
}

// The next line will allow an instance to be spawned at import time
// var _ = captureConfig{}.initializeFlags()
// vim: foldmethod=marker
