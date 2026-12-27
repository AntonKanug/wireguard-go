/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 * Copyright (c) Tailscale Inc & contributors
 */

package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	offset = virtioNetHdrLen
)

var (
	ip4PortA = netip.MustParseAddrPort("192.0.2.1:1")
	ip4PortB = netip.MustParseAddrPort("192.0.2.2:1")
	ip4PortC = netip.MustParseAddrPort("192.0.2.3:1")
	ip6PortA = netip.MustParseAddrPort("[2001:db8::1]:1")
	ip6PortB = netip.MustParseAddrPort("[2001:db8::2]:1")
	ip6PortC = netip.MustParseAddrPort("[2001:db8::3]:1")
)

func udp4PacketMutateIPFields(srcIPPort, dstIPPort netip.AddrPort, payloadLen int, ipFn func(*header.IPv4Fields)) []byte {
	totalLen := 28 + payloadLen
	b := make([]byte, offset+int(totalLen), 65535)
	ipv4H := header.IPv4(b[offset:])
	srcAs4 := srcIPPort.Addr().As4()
	dstAs4 := dstIPPort.Addr().As4()
	ipFields := &header.IPv4Fields{
		SrcAddr:     tcpip.AddrFromSlice(srcAs4[:]),
		DstAddr:     tcpip.AddrFromSlice(dstAs4[:]),
		Protocol:    unix.IPPROTO_UDP,
		TTL:         64,
		TotalLength: uint16(totalLen),
	}
	if ipFn != nil {
		ipFn(ipFields)
	}
	ipv4H.Encode(ipFields)
	udpH := header.UDP(b[offset+20:])
	udpH.Encode(&header.UDPFields{
		SrcPort: srcIPPort.Port(),
		DstPort: dstIPPort.Port(),
		Length:  uint16(payloadLen + udphLen),
	})
	ipv4H.SetChecksum(^ipv4H.CalculateChecksum())
	pseudoCsum := header.PseudoHeaderChecksum(unix.IPPROTO_UDP, ipv4H.SourceAddress(), ipv4H.DestinationAddress(), uint16(udphLen+payloadLen))
	udpH.SetChecksum(^udpH.CalculateChecksum(pseudoCsum))
	return b
}

func udp6Packet(srcIPPort, dstIPPort netip.AddrPort, payloadLen int) []byte {
	return udp6PacketMutateIPFields(srcIPPort, dstIPPort, payloadLen, nil)
}

func udp6PacketMutateIPFields(srcIPPort, dstIPPort netip.AddrPort, payloadLen int, ipFn func(*header.IPv6Fields)) []byte {
	totalLen := 48 + payloadLen
	b := make([]byte, offset+int(totalLen), 65535)
	ipv6H := header.IPv6(b[offset:])
	srcAs16 := srcIPPort.Addr().As16()
	dstAs16 := dstIPPort.Addr().As16()
	ipFields := &header.IPv6Fields{
		SrcAddr:           tcpip.AddrFromSlice(srcAs16[:]),
		DstAddr:           tcpip.AddrFromSlice(dstAs16[:]),
		TransportProtocol: unix.IPPROTO_UDP,
		HopLimit:          64,
		PayloadLength:     uint16(payloadLen + udphLen),
	}
	if ipFn != nil {
		ipFn(ipFields)
	}
	ipv6H.Encode(ipFields)
	udpH := header.UDP(b[offset+40:])
	udpH.Encode(&header.UDPFields{
		SrcPort: srcIPPort.Port(),
		DstPort: dstIPPort.Port(),
		Length:  uint16(payloadLen + udphLen),
	})
	pseudoCsum := header.PseudoHeaderChecksum(unix.IPPROTO_UDP, ipv6H.SourceAddress(), ipv6H.DestinationAddress(), uint16(udphLen+payloadLen))
	udpH.SetChecksum(^udpH.CalculateChecksum(pseudoCsum))
	return b
}

func udp4Packet(srcIPPort, dstIPPort netip.AddrPort, payloadLen int) []byte {
	return udp4PacketMutateIPFields(srcIPPort, dstIPPort, payloadLen, nil)
}

func tcp4PacketMutateIPFields(srcIPPort, dstIPPort netip.AddrPort, flags header.TCPFlags, segmentSize, seq uint32, ipFn func(*header.IPv4Fields)) []byte {
	totalLen := 40 + segmentSize
	b := make([]byte, offset+int(totalLen), 65535)
	ipv4H := header.IPv4(b[offset:])
	srcAs4 := srcIPPort.Addr().As4()
	dstAs4 := dstIPPort.Addr().As4()
	ipFields := &header.IPv4Fields{
		SrcAddr:     tcpip.AddrFromSlice(srcAs4[:]),
		DstAddr:     tcpip.AddrFromSlice(dstAs4[:]),
		Protocol:    unix.IPPROTO_TCP,
		TTL:         64,
		TotalLength: uint16(totalLen),
	}
	if ipFn != nil {
		ipFn(ipFields)
	}
	ipv4H.Encode(ipFields)
	tcpH := header.TCP(b[offset+20:])
	tcpH.Encode(&header.TCPFields{
		SrcPort:    srcIPPort.Port(),
		DstPort:    dstIPPort.Port(),
		SeqNum:     seq,
		AckNum:     1,
		DataOffset: 20,
		Flags:      flags,
		WindowSize: 3000,
	})
	ipv4H.SetChecksum(^ipv4H.CalculateChecksum())
	pseudoCsum := header.PseudoHeaderChecksum(unix.IPPROTO_TCP, ipv4H.SourceAddress(), ipv4H.DestinationAddress(), uint16(20+segmentSize))
	tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))
	return b
}

func tcp4Packet(srcIPPort, dstIPPort netip.AddrPort, flags header.TCPFlags, segmentSize, seq uint32) []byte {
	return tcp4PacketMutateIPFields(srcIPPort, dstIPPort, flags, segmentSize, seq, nil)
}

func tcp6PacketMutateIPFields(srcIPPort, dstIPPort netip.AddrPort, flags header.TCPFlags, segmentSize, seq uint32, ipFn func(*header.IPv6Fields)) []byte {
	totalLen := 60 + segmentSize
	b := make([]byte, offset+int(totalLen), 65535)
	ipv6H := header.IPv6(b[offset:])
	srcAs16 := srcIPPort.Addr().As16()
	dstAs16 := dstIPPort.Addr().As16()
	ipFields := &header.IPv6Fields{
		SrcAddr:           tcpip.AddrFromSlice(srcAs16[:]),
		DstAddr:           tcpip.AddrFromSlice(dstAs16[:]),
		TransportProtocol: unix.IPPROTO_TCP,
		HopLimit:          64,
		PayloadLength:     uint16(segmentSize + 20),
	}
	if ipFn != nil {
		ipFn(ipFields)
	}
	ipv6H.Encode(ipFields)
	tcpH := header.TCP(b[offset+40:])
	tcpH.Encode(&header.TCPFields{
		SrcPort:    srcIPPort.Port(),
		DstPort:    dstIPPort.Port(),
		SeqNum:     seq,
		AckNum:     1,
		DataOffset: 20,
		Flags:      flags,
		WindowSize: 3000,
	})
	pseudoCsum := header.PseudoHeaderChecksum(unix.IPPROTO_TCP, ipv6H.SourceAddress(), ipv6H.DestinationAddress(), uint16(20+segmentSize))
	tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))
	return b
}

func tcp6Packet(srcIPPort, dstIPPort netip.AddrPort, flags header.TCPFlags, segmentSize, seq uint32) []byte {
	return tcp6PacketMutateIPFields(srcIPPort, dstIPPort, flags, segmentSize, seq, nil)
}

func Test_handleVirtioRead(t *testing.T) {
	tests := []struct {
		name     string
		hdr      virtioNetHdr
		pktIn    []byte
		wantLens []int
		wantErr  bool
	}{
		{
			"tcp4",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_TCPV4,
				gsoSize:    100,
				hdrLen:     40,
				csumStart:  20,
				csumOffset: 16,
			},
			tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck|header.TCPFlagPsh, 200, 1),
			[]int{140, 140},
			false,
		},
		{
			"tcp6",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_TCPV6,
				gsoSize:    100,
				hdrLen:     60,
				csumStart:  40,
				csumOffset: 16,
			},
			tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck|header.TCPFlagPsh, 200, 1),
			[]int{160, 160},
			false,
		},
		{
			"udp4",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
				gsoSize:    100,
				hdrLen:     28,
				csumStart:  20,
				csumOffset: 6,
			},
			udp4Packet(ip4PortA, ip4PortB, 200),
			[]int{128, 128},
			false,
		},
		{
			"udp6",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
				gsoSize:    100,
				hdrLen:     48,
				csumStart:  40,
				csumOffset: 6,
			},
			udp6Packet(ip6PortA, ip6PortB, 200),
			[]int{148, 148},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := make([][]byte, conn.IdealBatchSize)
			sizes := make([]int, conn.IdealBatchSize)
			for i := range out {
				out[i] = make([]byte, 65535)
			}
			tt.hdr.encode(tt.pktIn)
			n, err := handleVirtioRead(tt.pktIn, out, sizes, offset)
			if err != nil {
				if tt.wantErr {
					return
				}
				t.Fatalf("got err: %v", err)
			}
			if n != len(tt.wantLens) {
				t.Fatalf("got %d packets, wanted %d", n, len(tt.wantLens))
			}
			for i := range tt.wantLens {
				if tt.wantLens[i] != sizes[i] {
					t.Fatalf("wantLens[%d]: %d != outSizes: %d", i, tt.wantLens[i], sizes[i])
				}
			}
		})
	}
}

func flipTCP4Checksum(b []byte) []byte {
	at := virtioNetHdrLen + 20 + 16 // 20 byte ipv4 header; tcp csum offset is 16
	b[at] ^= 0xFF
	b[at+1] ^= 0xFF
	return b
}

func flipUDP4Checksum(b []byte) []byte {
	at := virtioNetHdrLen + 20 + 6 // 20 byte ipv4 header; udp csum offset is 6
	b[at] ^= 0xFF
	b[at+1] ^= 0xFF
	return b
}

func Fuzz_handleGRO(f *testing.F) {
	pkt0 := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1)
	pkt1 := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101)
	pkt2 := tcp4Packet(ip4PortA, ip4PortC, header.TCPFlagAck, 100, 201)
	pkt3 := tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 1)
	pkt4 := tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 101)
	pkt5 := tcp6Packet(ip6PortA, ip6PortC, header.TCPFlagAck, 100, 201)
	pkt6 := udp4Packet(ip4PortA, ip4PortB, 100)
	pkt7 := udp4Packet(ip4PortA, ip4PortB, 100)
	pkt8 := udp4Packet(ip4PortA, ip4PortC, 100)
	pkt9 := udp6Packet(ip6PortA, ip6PortB, 100)
	pkt10 := udp6Packet(ip6PortA, ip6PortB, 100)
	pkt11 := udp6Packet(ip6PortA, ip6PortC, 100)
	f.Add(pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11, true, offset)
	f.Fuzz(func(t *testing.T, pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11 []byte, canUDPGRO bool, offset int) {
		pkts := [][]byte{pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11}
		wi := newGROToWrite()
		if err := handleGRO(pkts, offset, newTCPGROTable(), newUDPGROTable(), canUDPGRO, &wi); err != nil {
			return
		}
		var fragments int
		for _, iov := range wi.iovs {
			if len(iov) < 2 || len(iov[0]) < virtioNetHdrLen {
				t.Fatal("invalid output vector")
			}
			fragments += len(iov) - 1
		}
		if fragments != len(pkts) {
			t.Fatalf("got %d packet fragments, want %d", fragments, len(pkts))
		}
	})
}

func Test_handleGRO(t *testing.T) {
	tests := []struct {
		name        string
		pktsIn      [][]byte
		canUDPGRO   bool
		wantToWrite []int
		wantLens    []int
	}{
		{
			"multiple protocols and flows",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),   // tcp4 flow 1
				udp4Packet(ip4PortA, ip4PortB, 100),                         // udp4 flow 1
				udp4Packet(ip4PortA, ip4PortC, 100),                         // udp4 flow 2
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101), // tcp4 flow 1
				tcp4Packet(ip4PortA, ip4PortC, header.TCPFlagAck, 100, 201), // tcp4 flow 2
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 1),   // tcp6 flow 1
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 101), // tcp6 flow 1
				tcp6Packet(ip6PortA, ip6PortC, header.TCPFlagAck, 100, 201), // tcp6 flow 2
				udp4Packet(ip4PortA, ip4PortB, 100),                         // udp4 flow 1
				udp6Packet(ip6PortA, ip6PortB, 100),                         // udp6 flow 1
				udp6Packet(ip6PortA, ip6PortB, 100),                         // udp6 flow 1
			},
			true,
			[]int{0, 1, 2, 4, 5, 7, 9},
			[]int{240, 228, 128, 140, 260, 160, 248},
		},
		{
			"multiple protocols and flows no UDP GRO",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),   // tcp4 flow 1
				udp4Packet(ip4PortA, ip4PortB, 100),                         // udp4 flow 1
				udp4Packet(ip4PortA, ip4PortC, 100),                         // udp4 flow 2
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101), // tcp4 flow 1
				tcp4Packet(ip4PortA, ip4PortC, header.TCPFlagAck, 100, 201), // tcp4 flow 2
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 1),   // tcp6 flow 1
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 101), // tcp6 flow 1
				tcp6Packet(ip6PortA, ip6PortC, header.TCPFlagAck, 100, 201), // tcp6 flow 2
				udp4Packet(ip4PortA, ip4PortB, 100),                         // udp4 flow 1
				udp6Packet(ip6PortA, ip6PortB, 100),                         // udp6 flow 1
				udp6Packet(ip6PortA, ip6PortB, 100),                         // udp6 flow 1
			},
			false,
			[]int{0, 1, 2, 4, 5, 7, 8, 9, 10},
			[]int{240, 128, 128, 140, 260, 160, 128, 148, 148},
		},
		{
			"PSH interleaved",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),                     // v4 flow 1
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck|header.TCPFlagPsh, 100, 101), // v4 flow 1
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 201),                   // v4 flow 1
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 301),                   // v4 flow 1
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 1),                     // v6 flow 1
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck|header.TCPFlagPsh, 100, 101), // v6 flow 1
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 201),                   // v6 flow 1
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 301),                   // v6 flow 1
			},
			true,
			[]int{0, 2, 4, 6},
			[]int{240, 240, 260, 260},
		},
		{
			"coalesceItemInvalidCSum",
			[][]byte{
				flipTCP4Checksum(tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1)), // v4 flow 1 seq 1 len 100
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101),                 // v4 flow 1 seq 101 len 100
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 201),                 // v4 flow 1 seq 201 len 100
				flipUDP4Checksum(udp4Packet(ip4PortA, ip4PortB, 100)),
				udp4Packet(ip4PortA, ip4PortB, 100),
				udp4Packet(ip4PortA, ip4PortB, 100),
			},
			true,
			[]int{0, 1, 3, 4},
			[]int{140, 240, 128, 228},
		},
		{
			"out of order",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101), // v4 flow 1 seq 101 len 100
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),   // v4 flow 1 seq 1 len 100
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 201), // v4 flow 1 seq 201 len 100
			},
			true,
			[]int{1}, // prepending makes the second input the head
			[]int{340},
		},
		{
			"unequal TTL",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),
				tcp4PacketMutateIPFields(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101, func(fields *header.IPv4Fields) {
					fields.TTL++
				}),
				udp4Packet(ip4PortA, ip4PortB, 100),
				udp4PacketMutateIPFields(ip4PortA, ip4PortB, 100, func(fields *header.IPv4Fields) {
					fields.TTL++
				}),
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
		},
		{
			"unequal ToS",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),
				tcp4PacketMutateIPFields(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101, func(fields *header.IPv4Fields) {
					fields.TOS++
				}),
				udp4Packet(ip4PortA, ip4PortB, 100),
				udp4PacketMutateIPFields(ip4PortA, ip4PortB, 100, func(fields *header.IPv4Fields) {
					fields.TOS++
				}),
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
		},
		{
			"unequal flags more fragments set",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),
				tcp4PacketMutateIPFields(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101, func(fields *header.IPv4Fields) {
					fields.Flags = 1
				}),
				udp4Packet(ip4PortA, ip4PortB, 100),
				udp4PacketMutateIPFields(ip4PortA, ip4PortB, 100, func(fields *header.IPv4Fields) {
					fields.Flags = 1
				}),
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
		},
		{
			"unequal flags DF set",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),
				tcp4PacketMutateIPFields(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101, func(fields *header.IPv4Fields) {
					fields.Flags = 2
				}),
				udp4Packet(ip4PortA, ip4PortB, 100),
				udp4PacketMutateIPFields(ip4PortA, ip4PortB, 100, func(fields *header.IPv4Fields) {
					fields.Flags = 2
				}),
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{140, 140, 128, 128},
		},
		{
			"ipv6 unequal hop limit",
			[][]byte{
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 1),
				tcp6PacketMutateIPFields(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 101, func(fields *header.IPv6Fields) {
					fields.HopLimit++
				}),
				udp6Packet(ip6PortA, ip6PortB, 100),
				udp6PacketMutateIPFields(ip6PortA, ip6PortB, 100, func(fields *header.IPv6Fields) {
					fields.HopLimit++
				}),
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{160, 160, 148, 148},
		},
		{
			"ipv6 unequal traffic class",
			[][]byte{
				tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 1),
				tcp6PacketMutateIPFields(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 101, func(fields *header.IPv6Fields) {
					fields.TrafficClass++
				}),
				udp6Packet(ip6PortA, ip6PortB, 100),
				udp6PacketMutateIPFields(ip6PortA, ip6PortB, 100, func(fields *header.IPv6Fields) {
					fields.TrafficClass++
				}),
			},
			true,
			[]int{0, 1, 2, 3},
			[]int{160, 160, 148, 148},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wi := newGROToWrite()
			for i, p := range tt.pktsIn {
				tt.pktsIn[i] = slices.Clip(p)
			}
			if err := handleGRO(tt.pktsIn, offset, newTCPGROTable(), newUDPGROTable(), tt.canUDPGRO, &wi); err != nil {
				t.Fatal(err)
			}
			if len(wi.iovs) != len(tt.wantToWrite) {
				t.Fatalf("got %d packets, want %d", len(wi.iovs), len(tt.wantToWrite))
			}
			for i, head := range tt.wantToWrite {
				iov := wi.iovs[i]
				if &iov[1][0] != &tt.pktsIn[head][len(iov[0])] {
					t.Fatalf("wrong head for output %d", i)
				}
				if got := len(bytes.Join(iov, nil)) - virtioNetHdrLen; got != tt.wantLens[i] {
					t.Errorf("packet %d length %d, want %d", i, got, tt.wantLens[i])
				}
			}
		})
	}
}

func Test_packetIsGROCandidate(t *testing.T) {
	tcp4 := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1)[virtioNetHdrLen:]
	tcp4TooShort := tcp4[:39]
	ip4InvalidHeaderLen := make([]byte, len(tcp4))
	copy(ip4InvalidHeaderLen, tcp4)
	ip4InvalidHeaderLen[0] = 0x46
	ip4InvalidProtocol := make([]byte, len(tcp4))
	copy(ip4InvalidProtocol, tcp4)
	ip4InvalidProtocol[9] = unix.IPPROTO_GRE

	tcp6 := tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck, 100, 1)[virtioNetHdrLen:]
	tcp6TooShort := tcp6[:59]
	ip6InvalidProtocol := make([]byte, len(tcp6))
	copy(ip6InvalidProtocol, tcp6)
	ip6InvalidProtocol[6] = unix.IPPROTO_GRE

	udp4 := udp4Packet(ip4PortA, ip4PortB, 100)[virtioNetHdrLen:]
	udp4TooShort := udp4[:27]

	udp6 := udp6Packet(ip6PortA, ip6PortB, 100)[virtioNetHdrLen:]
	udp6TooShort := udp6[:47]

	tests := []struct {
		name      string
		b         []byte
		canUDPGRO bool
		want      groCandidateType
	}{
		{
			"tcp4",
			tcp4,
			true,
			tcp4GROCandidate,
		},
		{
			"tcp6",
			tcp6,
			true,
			tcp6GROCandidate,
		},
		{
			"udp4",
			udp4,
			true,
			udp4GROCandidate,
		},
		{
			"udp4 no support",
			udp4,
			false,
			notGROCandidate,
		},
		{
			"udp6",
			udp6,
			true,
			udp6GROCandidate,
		},
		{
			"udp6 no support",
			udp6,
			false,
			notGROCandidate,
		},
		{
			"udp4 too short",
			udp4TooShort,
			true,
			notGROCandidate,
		},
		{
			"udp6 too short",
			udp6TooShort,
			true,
			notGROCandidate,
		},
		{
			"tcp4 too short",
			tcp4TooShort,
			true,
			notGROCandidate,
		},
		{
			"tcp6 too short",
			tcp6TooShort,
			true,
			notGROCandidate,
		},
		{
			"invalid IP version",
			[]byte{0x00},
			true,
			notGROCandidate,
		},
		{
			"invalid IP header len",
			ip4InvalidHeaderLen,
			true,
			notGROCandidate,
		},
		{
			"ip4 invalid protocol",
			ip4InvalidProtocol,
			true,
			notGROCandidate,
		},
		{
			"ip6 invalid protocol",
			ip6InvalidProtocol,
			true,
			notGROCandidate,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := packetIsGROCandidate(tt.b, tt.canUDPGRO); got != tt.want {
				t.Errorf("packetIsGROCandidate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_udpPacketsCanCoalesce(t *testing.T) {
	udp4a := udp4Packet(ip4PortA, ip4PortB, 100)
	udp4b := udp4Packet(ip4PortA, ip4PortB, 100)
	udp4c := udp4Packet(ip4PortA, ip4PortB, 110)

	type args struct {
		pkt     []byte
		gsoSize uint16
		item    udpGROItem
		wi      groToWrite
	}
	tests := []struct {
		name string
		args args
		want canCoalesce
	}{
		{
			"coalesceAppend equal gso",
			args{
				pkt:     udp4a[offset:],
				gsoSize: 100,
				item: udpGROItem{
					gsoSize:    100,
					iphLen:     20,
					outputIdx:  0,
					payloadLen: 100,
				},
				wi: groToWrite{iovs: [][][]byte{{make([]byte, virtioNetHdrLen), udp4b[offset:]}}},
			},
			coalesceAppend,
		},
		{
			"coalesceAppend smaller gso",
			args{
				pkt:     udp4a[offset : len(udp4a)-90],
				gsoSize: 10,
				item: udpGROItem{
					gsoSize:    100,
					iphLen:     20,
					outputIdx:  0,
					payloadLen: 100,
				},
				wi: groToWrite{iovs: [][][]byte{{make([]byte, virtioNetHdrLen), udp4b[offset:]}}},
			},
			coalesceAppend,
		},
		{
			"coalesceUnavailable smaller gso previously appended",
			args{
				pkt:     udp4a[offset:],
				gsoSize: 100,
				item: udpGROItem{
					gsoSize:    100,
					iphLen:     20,
					outputIdx:  0,
					payloadLen: 110,
				},
				wi: groToWrite{iovs: [][][]byte{{make([]byte, virtioNetHdrLen), udp4c[offset:]}}},
			},
			coalesceUnavailable,
		},
		{
			"coalesceUnavailable larger following smaller",
			args{
				pkt:     udp4c[offset:],
				gsoSize: 110,
				item: udpGROItem{
					gsoSize:    100,
					iphLen:     20,
					outputIdx:  0,
					payloadLen: 100,
				},
				wi: groToWrite{iovs: [][][]byte{{make([]byte, virtioNetHdrLen), udp4a[offset:]}}},
			},
			coalesceUnavailable,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := udpPacketsCanCoalesce(tt.args.pkt, tt.args.gsoSize, tt.args.item, &tt.args.wi); got != tt.want {
				t.Errorf("udpPacketsCanCoalesce() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_handleGRO_invalidItemCsumClearsVirtioNetHdr(t *testing.T) {
	pkts := [][]byte{
		flipTCP4Checksum(tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1)),
		tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101),
		tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 201),
	}

	// Poison a recycled virtio header so a missing clear() is detectable.
	table := newTCPGROTable()
	wi := newGROToWrite()
	idx := wi.appendIov(nil)
	for i := range wi.iovs[idx][iovVirtioNetHdrIdx] {
		wi.iovs[idx][iovVirtioNetHdrIdx][i] = 0xAB
	}
	wi.reset()
	if err := handleGRO(pkts, offset, table, newUDPGROTable(), true, &wi); err != nil {
		t.Fatal(err)
	}

	// Verify pkts[0] is in toWrite where we expect
	if &wi.iovs[0][iovHeadPacketIdx][0] != &pkts[0][offset] {
		t.Fatal("pkts[0] not found in wi.iovs at expected, zero index")
	}

	// Verify pkts[0] is not in tcpGROTable
	if len(table.itemsByFlow) != 1 {
		t.Fatalf("unexpected tcpGROTable items len: %d", len(table.itemsByFlow))
	}
	for _, v := range table.itemsByFlow {
		if len(v) != 1 {
			t.Fatalf("unexpected tcpGROItems slice len: %d", len(v))
		}
		item := v[0]
		if item.sentSeq != 101 {
			t.Fatalf("unexpected starting seq num in tcpGROTable: %d", item.sentSeq)
		}
		if n := len(wi.iovs[item.outputIdx][iovFirstPayloadFragmentIdx:]); n != 1 {
			t.Fatalf("unexpected numMerged in tcpGROTable: %d", n)
		}
	}

	// pkt 0 is in toWrite and not present in tcpGROTable, so its virtioNetHdr
	// must have been cleared.
	for i, b := range wi.iovs[0][iovVirtioNetHdrIdx] {
		if b != 0 {
			t.Fatalf("wi.iovs[0] virtioNetHdr[%d] = 0x%x, want 0", i, b)
		}
	}
}

func TestGROLimits(t *testing.T) {
	// Exactly maxUint16 bytes, then the same two packets one byte over.
	for _, extra := range []int{0, 1} {
		for _, packets := range [][][]byte{
			{tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 32748, 1),
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, uint32(32747+extra), 32749)},
			{udp4Packet(ip4PortA, ip4PortB, 32754), udp4Packet(ip4PortA, ip4PortB, 32753+extra)},
		} {
			wi := newGROToWrite()
			if err := handleGRO(packets, offset, newTCPGROTable(), newUDPGROTable(), true, &wi); err != nil {
				t.Fatal(err)
			}
			if len(wi.iovs) != 1+extra {
				t.Fatalf("protocol %d, %d bytes: got %d packets, want %d", packets[0][offset+9], maxUint16+extra, len(wi.iovs), 1+extra)
			}
			if extra == 0 && binary.BigEndian.Uint16(wi.iovs[0][0][virtioNetHdrLen+2:]) != maxUint16 {
				t.Fatal("incorrect IPv4 length at limit")
			}
		}
	}
}

func TestGROVectorOwnership(t *testing.T) {
	// A prepend changes the head, but PSH still belongs on the final segment.
	last := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagPsh|header.TCPFlagAck, 80, 101)
	first := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1)
	before := slices.Clone(first)
	// The duplicate packet aliases the first output's storage.
	wi := newGROToWrite()
	if err := handleGRO([][]byte{last, first, first}, offset, newTCPGROTable(), newUDPGROTable(), true, &wi); err != nil {
		t.Fatal(err)
	}
	if len(wi.iovs) != 2 || len(wi.iovs[0]) != 3 || !bytes.Equal(first, before) ||
		!bytes.Equal(wi.iovs[1][1], before[offset:]) {
		t.Fatal("merged headers changed the duplicate input")
	}
	iov := wi.iovs[0]
	var hdr virtioNetHdr
	if err := hdr.decode(iov[0]); err != nil {
		t.Fatal(err)
	}
	want := virtioNetHdr{flags: unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: unix.VIRTIO_NET_HDR_GSO_TCPV4, hdrLen: 40, gsoSize: 100, csumStart: 20, csumOffset: 16}
	if hdr != want || &iov[1][0] != &first[offset+40] || &iov[2][0] != &last[offset+40] {
		t.Fatalf("wrong segment order or virtio header: %+v", hdr)
	}
	pkt := bytes.Join(iov, nil)[virtioNetHdrLen:]
	if pkt[20+tcpFlagsOffset]&tcpFlagPSH == 0 || int(binary.BigEndian.Uint16(pkt[2:])) != len(pkt) || checksum(pkt[:20], 0) != 0xffff {
		t.Fatal("wrong PSH, IP length, or IP checksum")
	}
	wi.reset()
	if iov[1] != nil || iov[2] != nil {
		t.Fatal("retained payload after reset")
	}
	if err := handleGRO([][]byte{first}, offset, newTCPGROTable(), newUDPGROTable(), true, &wi); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wi.iovs[0][0], make([]byte, virtioNetHdrLen)) {
		t.Fatal("stale virtio header")
	}
}

func TestGROStandaloneUDPPreservesOrder(t *testing.T) {
	data := udp4Packet(ip4PortA, ip4PortB, 100)
	malformed := slices.Clone(data)
	binary.BigEndian.PutUint16(malformed[offset+24:], udphLen)
	fragment := udp4PacketMutateIPFields(ip4PortA, ip4PortB, 100, func(fields *header.IPv4Fields) { fields.Flags = 1 })
	for _, middle := range [][]byte{udp4Packet(ip4PortA, ip4PortB, 0), malformed, fragment} {
		wi := newGROToWrite()
		packets := [][]byte{data, middle, data}
		if err := handleGRO(packets, offset, newTCPGROTable(), newUDPGROTable(), true, &wi); err != nil {
			t.Fatal(err)
		}
		if len(wi.iovs) != len(packets) {
			t.Fatal("coalesced across a standalone UDP packet")
		}
		for i, p := range packets {
			if !bytes.Equal(wi.iovs[i][1], p[offset:]) {
				t.Fatalf("UDP packet %d out of order", i)
			}
		}
	}
}

type failFirstWrite struct {
	syscall.RawConn
	failed bool
}

func (c *failFirstWrite) Write(f func(uintptr) bool) error {
	if !c.failed {
		c.failed = true
		return syscall.EIO
	}
	return c.RawConn.Write(f)
}

func TestNativeTunWrite(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	tun := NativeTun{tunFile: w, rawConn: raw, vnetHdr: true, udpGSO: true, tcpGROTable: newTCPGROTable(), udpGROTable: newUDPGROTable(), toWrite: newGROToWrite()}
	packet := udp6Packet(ip6PortA, ip6PortB, 100)
	for _, bad := range [][][]byte{{packet, nil}, {packet, packet[:offset]}} {
		if n, err := tun.Write(bad, offset); n != 0 || err == nil {
			t.Fatalf("invalid batch: %d, %v", n, err)
		}
	}
	if n, err := tun.Write([][]byte{packet}, offset-1); n != 0 || err == nil {
		t.Fatalf("short headroom: %d, %v", n, err)
	}
	check := func(batch [][]byte, expected int) []byte {
		t.Helper()
		n, err := tun.Write(batch, offset)
		if err != nil || n != expected {
			t.Fatalf("write got %d, %v, want %d bytes", n, err, expected)
		}
		out := make([]byte, n)
		if _, err := io.ReadFull(r, out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := check([][]byte{packet, packet}, virtioNetHdrLen+48+200)
	var hdr virtioNetHdr
	if err := hdr.decode(out); err != nil {
		t.Fatal(err)
	}
	want := virtioNetHdr{flags: unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: unix.VIRTIO_NET_HDR_GSO_UDP_L4, hdrLen: 48, gsoSize: 100, csumStart: 40, csumOffset: 6}
	if hdr != want || binary.BigEndian.Uint16(out[offset+4:]) != 208 || binary.BigEndian.Uint16(out[offset+44:]) != 208 {
		t.Fatal("wrong IPv6 or UDP header")
	}
	large := make([][]byte, conn.IdealBatchSize+1)
	small := udp6Packet(ip6PortA, ip6PortB, 1)
	for i := range large {
		large[i] = small
	}
	check(large, 2*(virtioNetHdrLen+48)+len(large))
	large[conn.IdealBatchSize] = nil
	if n, err := tun.Write(large, offset); n != 0 || err == nil {
		t.Fatalf("invalid trailing packet: %d, %v", n, err)
	}
	large[conn.IdealBatchSize] = small
	tun.rawConn = &failFirstWrite{RawConn: raw}
	if n, err := tun.Write(large, offset); n != len(small) || !errors.Is(err, syscall.EIO) {
		t.Fatalf("write after error: %d, %v, want %d bytes and EIO", n, err, len(small))
	}
	tail := make([]byte, len(small))
	if _, err := io.ReadFull(r, tail); err != nil || !bytes.Equal(tail, small) {
		t.Fatalf("lost trailing packet after write error: %v", err)
	}
	tun.rawConn = raw
	tun.udpGSO = false
	if got := check([][]byte{packet, packet}, 2*len(packet)); !bytes.Equal(got, bytes.Repeat(packet, 2)) {
		t.Fatal("UDP GRO disabled")
	}
	tun.vnetHdr = false
	if n, err := tun.Write([][]byte{packet}, -1); n != 0 || err == nil {
		t.Fatal("invalid offset accepted")
	}
	if got := check([][]byte{packet}, len(packet)-offset); !bytes.Equal(got, packet[offset:]) {
		t.Fatal("unexpected bytes without virtio headers")
	}
	tun.vnetHdr = true
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := tun.Write([][]byte{packet}, offset); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed TUN: %d, %v", n, err)
	}
}

func TestNativeTunWriteShort(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var size int
	if e := raw.Control(func(fd uintptr) {
		size, err = unix.FcntlInt(fd, unix.F_GETPIPE_SZ, 0)
		if err == nil {
			err = unix.SetNonblock(int(fd), true)
		}
	}); e != nil {
		t.Fatal(e)
	}
	if err != nil {
		t.Fatal(err)
	}
	tun := NativeTun{tunFile: w, rawConn: raw, vnetHdr: true, tcpGROTable: newTCPGROTable(), udpGROTable: newUDPGROTable(), toWrite: newGROToWrite()}
	// A nonblocking write bigger than the pipe fits only a prefix.
	n, err := tun.Write([][]byte{make([]byte, size+offset)}, offset)
	if !errors.Is(err, io.ErrShortWrite) || n != 0 {
		t.Fatalf("short write: %d, %v", n, err)
	}
}

func TestGROTransportFields(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		first, last          []byte
		proto                uint8
		ipLen, l4Len, csumAt int
	}{
		{"TCP4", tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 3, 1),
			tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 2, 4), unix.IPPROTO_TCP, 20, 20, 16},
		{"UDP6", udp6Packet(ip6PortA, ip6PortB, 3), udp6Packet(ip6PortA, ip6PortB, 2), unix.IPPROTO_UDP, 40, 8, 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src, dst := ip4PortA, ip4PortB
			if tt.ipLen == 40 {
				src, dst = ip6PortA, ip6PortB
			}
			pseudo := func(n int) uint16 {
				return pseudoHeaderChecksumRefNoFold(tt.proto, src.Addr().AsSlice(), dst.Addr().AsSlice(), uint16(n))
			}
			fill := func(buf []byte, data string) {
				l4 := buf[offset+tt.ipLen:]
				copy(l4[tt.l4Len:], data)
				binary.BigEndian.PutUint16(l4[tt.csumAt:], 0)
				binary.BigEndian.PutUint16(l4[tt.csumAt:], ^checksumRef(l4, pseudo(len(l4))))
				if !checksumValid(buf[offset:], uint8(tt.ipLen), tt.proto, tt.ipLen == 40) {
					t.Fatal("invalid input checksum")
				}
			}
			fill(tt.first, "abc")
			fill(tt.last, "de")
			merge := func(a, b []byte) [][][]byte {
				t.Helper()
				wi := newGROToWrite()
				if err := handleGRO([][]byte{a, b}, offset, newTCPGROTable(), newUDPGROTable(), true, &wi); err != nil {
					t.Fatal(err)
				}
				return wi.iovs
			}
			out := merge(tt.first, tt.last)
			if len(out) != 1 {
				t.Fatal("expected one merged packet")
			}
			l4 := bytes.Join(out[0], nil)[virtioNetHdrLen+tt.ipLen:]
			if string(l4[tt.l4Len:]) != "abcde" || binary.BigEndian.Uint16(l4[tt.csumAt:]) != pseudo(tt.l4Len+5) {
				t.Fatal("wrong payload order or partial checksum")
			}
			if tt.proto == unix.IPPROTO_TCP {
				// The second segment reopens the window with the same ACK.
				binary.BigEndian.PutUint16(tt.first[offset+tt.ipLen+14:], 0)
				fill(tt.first, "abc")
				for _, pair := range [][2][]byte{{tt.first, tt.last}, {tt.last, tt.first}} {
					out := merge(pair[0], pair[1])
					if len(out) != 2 || !bytes.Equal(bytes.Join(out[0], nil), pair[0]) || !bytes.Equal(bytes.Join(out[1], nil), pair[1]) {
						t.Fatal("lost or reordered a TCP window update")
					}
				}
			}
		})
	}
}

type notifyBlockedWrite struct {
	syscall.RawConn
	blocked chan struct{}
}

func (c notifyBlockedWrite) Write(f func(uintptr) bool) error {
	return c.RawConn.Write(func(fd uintptr) bool {
		done := f(fd)
		if !done && c.blocked != nil {
			close(c.blocked)
			c.blocked = nil
		}
		return done
	})
}

func TestNativeTunCloseBlockedWrite(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer r.Close()
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// Fill the pipe so writev returns EAGAIN and RawConn.Write must poll.
	if err := raw.Control(func(fd uintptr) {
		size, err := unix.FcntlInt(fd, unix.F_GETPIPE_SZ, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.SetNonblock(int(fd), true); err != nil {
			t.Fatal(err)
		}
		if n, err := unix.Write(int(fd), make([]byte, size)); n != size || err != nil {
			t.Fatalf("filling pipe: wrote %d of %d bytes: %v", n, size, err)
		}
	}); err != nil {
		t.Fatal(err)
	}

	blocked := make(chan struct{})
	tun := NativeTun{tunFile: w, rawConn: notifyBlockedWrite{raw, blocked}, vnetHdr: true, tcpGROTable: newTCPGROTable(), udpGROTable: newUDPGROTable(), toWrite: newGROToWrite()}
	written := make(chan error, 1)
	closed := make(chan error, 1)
	timeout := time.After(5 * time.Second)
	go func() {
		_, err := tun.Write([][]byte{udp6Packet(ip6PortA, ip6PortB, 100)}, offset)
		written <- err
	}()
	select {
	case <-blocked:
	case err := <-written:
		t.Fatalf("write returned before blocking: %v", err)
	case <-timeout:
		t.Fatal("write did not block")
	}
	go func() { closed <- tun.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-timeout:
		t.Fatal("close blocked behind write")
	}
	select {
	case err := <-written:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("write returned %v, want os.ErrClosed", err)
		}
	case <-timeout:
		t.Fatal("close did not unblock write")
	}
}
