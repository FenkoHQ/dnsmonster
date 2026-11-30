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
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	mkdns "github.com/miekg/dns"
	"github.com/mosajjal/dnsmonster/internal/util"
	"github.com/rcrowley/go-metrics"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

const (
	ipVersion4 = 4
	ipVersion6 = 6
)

// maskIPs applies --maskSize4 or --maskSize6 to both ends of a flow,
// e.g. a mask size of 24 turns 10.1.2.3 into 10.1.2.0.
func maskIPs(ipVersion uint8, src, dst net.IP) (net.IP, net.IP) {
	maskSize := util.GeneralFlags.MaskSize4
	bitSize := 8 * net.IPv4len
	if ipVersion == ipVersion6 {
		maskSize = util.GeneralFlags.MaskSize6
		bitSize = 8 * net.IPv6len
	}

	mask := net.CIDRMask(maskSize, bitSize)
	return src.Mask(mask), dst.Mask(mask)
}

// isDNSPort reports whether either end of a flow is on the monitored --port.
func (config *captureConfig) isDNSPort(src, dst uint16) bool {
	port := util.SafeUintToUint16(config.Port)
	return src == port || dst == port
}

func (config *captureConfig) processTransport(foundLayerTypes *[]gopacket.LayerType, udp *layers.UDP, tcp *layers.TCP, flow gopacket.Flow, timestamp time.Time, IPVersion uint8, SrcIP, DstIP net.IP) {
	for _, layerType := range *foundLayerTypes {
		switch layerType {
		case layers.LayerTypeUDP:
			if !config.isDNSPort(uint16(udp.SrcPort), uint16(udp.DstPort)) {
				continue
			}

			msg := mkdns.Msg{}
			if err := msg.Unpack(udp.Payload); err != nil {
				continue
			}

			maskedSrc, maskedDst := maskIPs(IPVersion, SrcIP, DstIP)
			config.resultChannel <- util.DNSResult{
				Timestamp:    timestamp,
				DNS:          msg,
				IPVersion:    IPVersion,
				SrcIP:        maskedSrc,
				DstIP:        maskedDst,
				DstPort:      uint16(udp.DstPort),
				Protocol:     "udp",
				PacketLength: util.SafeIntToUint16(len(udp.Payload)),
				SrcPort:      uint16(udp.SrcPort),
			}
		case layers.LayerTypeTCP:
			if !config.isDNSPort(uint16(tcp.SrcPort), uint16(tcp.DstPort)) {
				continue
			}

			config.tcpAssembly <- tcpPacket{
				IPVersion: IPVersion,
				tcp:       *tcp,
				timestamp: timestamp,
				flow:      flow,
			}
		}
	}
}

func (config *captureConfig) inputHandlerWorker(ctx context.Context, p chan *rawPacketBytes) error {
	decodingErrors := metrics.GetOrRegisterCounter("decodingErrors", metrics.DefaultRegistry)

	var detectIP detectIP
	var ethLayer layers.Ethernet
	var vlan layers.Dot1Q
	var vxlan layers.VXLAN
	var ip4 layers.IPv4
	var ip6 layers.IPv6
	var udp layers.UDP
	var tcp layers.TCP

	startLayer := layers.LayerTypeEthernet
	decodeLayers := []gopacket.DecodingLayer{
		&ethLayer,
		&vlan,
		&vxlan,
		&ip4,
		&ip6,
		&udp,
		&tcp,
	}
	// Use the IP Family detector when no ethernet frame is present.
	if config.NoEthernetframe {
		decodeLayers[0] = &detectIP
		startLayer = layerTypeDetectIP
	}

	parser := gopacket.NewDecodingLayerParser(startLayer, decodeLayers...)

	// The parser stops at the first layer it has no decoder for. That is the
	// DNS payload of every UDP packet on port 53, which miekg/dns parses
	// later, so it must not count as a decoding error.
	parser.IgnoreUnsupported = true

	// Linux cooked captures (`tcpdump -i any`) carry a 16-byte pseudo header
	// where Ethernet would be, so they need their own entry point.
	var cooked layers.LinuxSLL
	cookedParser := gopacket.NewDecodingLayerParser(layers.LayerTypeLinuxSLL, &cooked, &vlan, &ip4, &ip6, &udp, &tcp)
	cookedParser.IgnoreUnsupported = true

	foundLayerTypes := []gopacket.LayerType{}
	for {
		select {
		case packet := <-p:
			timestamp := packet.info.Timestamp
			if timestamp.IsZero() {
				timestamp = time.Now()
			}
			packetParser := parser
			if packet.linkType == layers.LinkTypeLinuxSLL {
				packetParser = cookedParser
			}

			if err := packetParser.DecodeLayers(packet.bytes, &foundLayerTypes); err != nil {
				log.Debugf("Error decoding layers: %v", err)
				decodingErrors.Inc(1)
			}
			// first parse the ip layer, so we can find fragmented packets
			for _, layerType := range foundLayerTypes {
				switch layerType {
				case layers.LayerTypeIPv4:
					// Check for fragmentation
					if ip4.Flags&layers.IPv4DontFragment == 0 && (ip4.Flags&layers.IPv4MoreFragments != 0 || ip4.FragOffset != 0) {
						// Packet is fragmented, send it to the defragger
						config.ip4Defrgger <- ipv4ToDefrag{
							ip4,
							timestamp,
						}
					} else {
						// log.Infof("packet %v coming to %p\n", timestamp, &encoder)
						config.processTransport(&foundLayerTypes, &udp, &tcp, ip4.NetworkFlow(), timestamp, ipVersion4, ip4.SrcIP, ip4.DstIP)
					}
				case layers.LayerTypeIPv6:
					// Store the packet metadata
					if ip6.NextHeader == layers.IPProtocolIPv6Fragment {
						// the fragment header follows the IPv6 header whatever the
						// link framing, so decode it from there. A truncated one is
						// counted and dropped.
						frag, err := decodeIPv6Fragment(ip6.Payload)
						if err != nil {
							log.Debugf("Error decoding IPv6 fragment: %v", err)
							decodingErrors.Inc(1)
							continue
						}

						config.ip6Defrgger <- ipv6FragmentInfo{
							ip6,
							frag,
							timestamp,
						}
					} else {
						config.processTransport(&foundLayerTypes, &udp, &tcp, ip6.NetworkFlow(), timestamp, ipVersion6, ip6.SrcIP, ip6.DstIP)
					}
				}
			}
		case <-ctx.Done():
			return nil
		}

	}
}

// ipv6FragHeaderLen is the fixed size of the IPv6 fragment header (RFC 8200).
const ipv6FragHeaderLen = 8

// decodeIPv6Fragment reads the fragment header that starts an IPv6 payload:
//
//	| next header | reserved | offset (13 bits) | res (2) | M | identification |
//	      1 byte     1 byte             2 bytes                     4 bytes
func decodeIPv6Fragment(data []byte) (layers.IPv6Fragment, error) {
	if len(data) < ipv6FragHeaderLen {
		return layers.IPv6Fragment{}, fmt.Errorf("IPv6 fragment header needs %d bytes, got %d", ipv6FragHeaderLen, len(data))
	}

	return layers.IPv6Fragment{
		BaseLayer:      layers.BaseLayer{Contents: data[:ipv6FragHeaderLen], Payload: data[ipv6FragHeaderLen:]},
		NextHeader:     layers.IPProtocol(data[0]),
		Reserved1:      data[1],
		FragmentOffset: binary.BigEndian.Uint16(data[2:4]) >> 3,
		Reserved2:      data[3] & 0x6 >> 1,
		MoreFragments:  data[3]&0x1 != 0,
		Identification: binary.BigEndian.Uint32(data[4:8]),
	}, nil
}

func (config *captureConfig) StartPacketDecoder(ctx context.Context) error {
	var udp layers.UDP
	var tcp layers.TCP

	parserOnlyUDP := gopacket.NewDecodingLayerParser(
		layers.LayerTypeUDP,
		&udp,
	)
	parserOnlyTCP := gopacket.NewDecodingLayerParser(
		layers.LayerTypeTCP,
		&tcp,
	)
	foundLayerTypes := []gopacket.LayerType{}

	// Create a single errgroup for all input handler workers
	g, gCtx := errgroup.WithContext(ctx)
	for i := 0; i < util.SafeUintToInt(config.PacketHandlerCount); i++ {
		log.Infof("Creating handler #%d", i)
		g.Go(func() error { return config.inputHandlerWorker(gCtx, config.processingChannel) })
	}

	// Wait for workers in a separate goroutine so errors propagate
	go func() {
		if err := g.Wait(); err != nil {
			log.Errorf("input handler worker error: %v", err)
		}
	}()

	for {
		select {
		case data := <-config.tcpReturnChannel:
			msg := mkdns.Msg{}
			if err := msg.Unpack(data.data); err != nil {
				break
			}

			maskedSrc, maskedDst := maskIPs(data.IPVersion, data.SrcIP, data.DstIP)
			config.resultChannel <- util.DNSResult{
				Timestamp:    data.timestamp,
				DNS:          msg,
				IPVersion:    data.IPVersion,
				SrcIP:        maskedSrc,
				DstIP:        maskedDst,
				Protocol:     "tcp",
				PacketLength: util.SafeIntToUint16(len(data.data)),
			}
		case packet := <-config.ip4DefrggerReturn:
			// Packet was defragged, parse the remaining data
			if packet.ip.Protocol == layers.IPProtocolUDP {
				parserOnlyUDP.DecodeLayers(packet.ip.Payload, &foundLayerTypes)
			} else if packet.ip.Protocol == layers.IPProtocolTCP {
				parserOnlyTCP.DecodeLayers(packet.ip.Payload, &foundLayerTypes)
			} else {
				// Protocol not supported
				break
			}
			config.processTransport(&foundLayerTypes, &udp, &tcp, packet.ip.NetworkFlow(), packet.timestamp, ipVersion4, packet.ip.SrcIP, packet.ip.DstIP)
		case packet := <-config.ip6DefrggerReturn:
			// Packet was defragged, parse the remaining data
			if packet.ip.NextHeader == layers.IPProtocolUDP {
				parserOnlyUDP.DecodeLayers(packet.ip.Payload, &foundLayerTypes)
			} else if packet.ip.NextHeader == layers.IPProtocolTCP {
				parserOnlyTCP.DecodeLayers(packet.ip.Payload, &foundLayerTypes)
			} else {
				// Protocol not supported
				break
			}
			config.processTransport(&foundLayerTypes, &udp, &tcp, packet.ip.NetworkFlow(), packet.timestamp, ipVersion6, packet.ip.SrcIP, packet.ip.DstIP)
		case <-ctx.Done():
			return nil
		}
	}
}

// vim: foldmethod=marker
