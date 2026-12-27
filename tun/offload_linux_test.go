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
			out := make([]byte, 2*(1<<16-1))
			packets := make([]ReadPacket, conn.IdealBatchSize)
			tt.hdr.encode(tt.pktIn)
			n, err := handleVirtioRead(tt.pktIn, out, packets)
			if err != nil {
				if tt.wantErr {
					return
				}
				t.Fatalf("got err: %v", err)
			}
			if n != len(tt.wantLens) {
				t.Fatalf("got %d packets, wanted %d", n, len(tt.wantLens))
			}
			for i, wantLen := range tt.wantLens {
				if packets[i].Size != wantLen {
					t.Fatalf(
						"packet[%d] size: got %d, want %d",
						i, packets[i].Size, wantLen,
					)
				}

				wantOffset := ReadPacketSpacing
				if i > 0 {
					prev := packets[i-1]
					wantOffset = prev.Offset + prev.Size + ReadPacketSpacing
				}
				if packets[i].Offset != wantOffset {
					t.Fatalf(
						"packet[%d] offset: got %d, want %d",
						i, packets[i].Offset, wantOffset,
					)
				}
			}
		})
	}
}

// A GSO packet aggregated by NIC hardware GRO and forwarded into the TUN
// device is CHECKSUM_UNNECESSARY rather than CHECKSUM_PARTIAL, so the kernel
// sends it without VIRTIO_NET_HDR_F_NEEDS_CSUM and with csum_start and
// csum_offset left at zero.
func Test_handleVirtioReadNoCsumOffsets(t *testing.T) {
	ip4PortPriv := netip.MustParseAddrPort("10.0.0.1:1")
	hwGRO := func(gsoType uint8) virtioNetHdr {
		return virtioNetHdr{
			flags:   unix.VIRTIO_NET_HDR_F_DATA_VALID,
			gsoType: gsoType,
			gsoSize: 100,
		}
	}
	tests := []struct {
		name     string
		hdr      virtioNetHdr
		pktIn    []byte
		wantLens []int
		isV6     bool
		proto    uint8
	}{
		{"tcp4", hwGRO(unix.VIRTIO_NET_HDR_GSO_TCPV4), tcp4Packet(ip4PortPriv, ip4PortB, header.TCPFlagAck|header.TCPFlagPsh, 250, 1), []int{140, 140, 90}, false, unix.IPPROTO_TCP},
		{"tcp6", hwGRO(unix.VIRTIO_NET_HDR_GSO_TCPV6), tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck|header.TCPFlagPsh, 250, 1), []int{160, 160, 110}, true, unix.IPPROTO_TCP},
		{"udp4", hwGRO(unix.VIRTIO_NET_HDR_GSO_UDP_L4), udp4Packet(ip4PortPriv, ip4PortB, 250), []int{128, 128, 78}, false, unix.IPPROTO_UDP},
		{"udp6", hwGRO(unix.VIRTIO_NET_HDR_GSO_UDP_L4), udp6Packet(ip6PortA, ip6PortB, 250), []int{148, 148, 98}, true, unix.IPPROTO_UDP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := make([]byte, 2*(1<<16-1))
			packets := make([]ReadPacket, conn.IdealBatchSize)
			tt.hdr.encode(tt.pktIn)
			n, err := handleVirtioRead(tt.pktIn, out, packets)
			if err != nil {
				t.Fatalf("got err: %v", err)
			}
			if n != len(tt.wantLens) {
				t.Fatalf("got %d packets, wanted %d", n, len(tt.wantLens))
			}
			wantSeq := uint32(1)
			for i, wantLen := range tt.wantLens {
				if packets[i].Size != wantLen {
					t.Fatalf("packet[%d] size: got %d, want %d", i, packets[i].Size, wantLen)
				}
				pkt := out[packets[i].Offset : packets[i].Offset+packets[i].Size]
				iphLen := 20
				if tt.isV6 {
					iphLen = 40
				} else if !header.IPv4(pkt).IsChecksumValid() {
					t.Fatalf("packet[%d]: invalid IPv4 checksum", i)
				}
				if !checksumValid(pkt, uint8(iphLen), tt.proto, tt.isV6) {
					t.Fatalf("packet[%d]: invalid transport checksum", i)
				}
				if tt.proto == unix.IPPROTO_TCP {
					if seq := header.TCP(pkt[iphLen:]).SequenceNumber(); seq != wantSeq {
						t.Fatalf("packet[%d]: seq %d, want %d", i, seq, wantSeq)
					}
					wantSeq += uint32(wantLen - iphLen - 20)
				}
			}
		})
	}
}

// A hardware-GRO packet whose offsets cannot be repaired, such as IPv6 with an
// extension header, is dropped without closing the device.
func Test_handleVirtioReadNoCsumOffsetsUnsupported(t *testing.T) {
	pkt := tcp6Packet(ip6PortA, ip6PortB, header.TCPFlagAck|header.TCPFlagPsh, 250, 1)
	pkt[virtioNetHdrLen+6] = unix.IPPROTO_HOPOPTS
	hdr := virtioNetHdr{
		flags:   unix.VIRTIO_NET_HDR_F_DATA_VALID,
		gsoType: unix.VIRTIO_NET_HDR_GSO_TCPV6,
		gsoSize: 100,
	}
	hdr.encode(pkt)
	out := make([]byte, 2*(1<<16-1))
	packets := make([]ReadPacket, conn.IdealBatchSize)
	n, err := handleVirtioRead(pkt, out, packets)
	if err != nil || n != 0 {
		t.Fatalf("got n=%d err=%v, want n=0 err=nil", n, err)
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
	f.Add(pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11, 0, offset)
	f.Fuzz(func(t *testing.T, pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11 []byte, gro int, offset int) {
		pkts := [][]byte{pkt0, pkt1, pkt2, pkt3, pkt4, pkt5, pkt6, pkt7, pkt8, pkt9, pkt10, pkt11}
		wi := newGROToWrite()
		handleGRO(pkts, offset, newTCPGROTable(), newUDPGROTable(), groDisablementFlags(gro), &wi)
		if len(wi.iovs) > len(pkts) {
			t.Errorf("len(wi.iovs): %d > len(pkts): %d", len(wi.iovs), len(pkts))
		}
	})
}

func Test_handleGRO(t *testing.T) {
	tests := []struct {
		name     string
		pktsIn   [][]byte
		gro      groDisablementFlags
		wantLens [][]int
		wantErr  bool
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
			0,
			[][]int{
				{virtioNetHdrLen, 140, 100}, // tcp4 A->B merged
				{virtioNetHdrLen, 128, 100}, // udp4 A->B merged
				{virtioNetHdrLen, 128},      // udp4 A->C
				{virtioNetHdrLen, 140},      // tcp4 A->C
				{virtioNetHdrLen, 160, 100}, // tcp6 A->B merged
				{virtioNetHdrLen, 160},      // tcp6 A->C
				{virtioNetHdrLen, 148, 100}, // udp6 A->B merged
			},
			false,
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
			udpGRODisabled,
			[][]int{
				{virtioNetHdrLen, 140, 100}, // tcp4 A->B merged
				{virtioNetHdrLen, 128},      // udp4 A->B noop
				{virtioNetHdrLen, 128},      // udp4 A->C noop
				{virtioNetHdrLen, 140},      // tcp4 A->C
				{virtioNetHdrLen, 160, 100}, // tcp6 A->B merged
				{virtioNetHdrLen, 160},      // tcp6 A->C
				{virtioNetHdrLen, 128},      // udp4 A->B noop
				{virtioNetHdrLen, 148},      // udp6 A->B noop
				{virtioNetHdrLen, 148},      // udp6 A->B noop
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 140, 100}, // v4 merged (seq 1+101 PSH)
				{virtioNetHdrLen, 140, 100}, // v4 merged (seq 201+301)
				{virtioNetHdrLen, 160, 100}, // v6 merged (seq 1+101 PSH)
				{virtioNetHdrLen, 160, 100}, // v6 merged (seq 201+301)
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 140},      // tcp4 bad csum, unmerged
				{virtioNetHdrLen, 140, 100}, // tcp4 merged (seq 101+201)
				{virtioNetHdrLen, 128},      // udp4 bad csum, unmerged
				{virtioNetHdrLen, 128, 100}, // udp4 merged
			},
			false,
		},
		{
			"out of order",
			[][]byte{
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101), // v4 flow 1 seq 101 len 100
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1),   // v4 flow 1 seq 1 len 100
				tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 201), // v4 flow 1 seq 201 len 100
			},
			0,
			[][]int{
				{virtioNetHdrLen, 140, 100, 100}, // prepend seq 1, original seq 101 payload, append seq 201
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 128},
				{virtioNetHdrLen, 128},
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 128},
				{virtioNetHdrLen, 128},
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 128},
				{virtioNetHdrLen, 128},
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 140},
				{virtioNetHdrLen, 128},
				{virtioNetHdrLen, 128},
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 160},
				{virtioNetHdrLen, 160},
				{virtioNetHdrLen, 148},
				{virtioNetHdrLen, 148},
			},
			false,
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
			0,
			[][]int{
				{virtioNetHdrLen, 160},
				{virtioNetHdrLen, 160},
				{virtioNetHdrLen, 148},
				{virtioNetHdrLen, 148},
			},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wi := newGROToWrite()
			for range 2 { // validating reset() correctness
				wi.reset()
				// Deep copy pktsIn since coalesce accounting mutates head packet headers.
				pktsIn := make([][]byte, len(tt.pktsIn))
				for k, p := range tt.pktsIn {
					pktsIn[k] = slices.Clone(p)
				}
				err := handleGRO(pktsIn, offset, newTCPGROTable(), newUDPGROTable(), tt.gro, &wi)
				if err != nil {
					if tt.wantErr {
						return
					}
					t.Fatalf("got err: %v", err)
				}
				if len(wi.iovs) != len(tt.wantLens) {
					t.Fatalf("got %d packets, wanted %d", len(wi.iovs), len(tt.wantLens))
				}
				for i, wantFragLens := range tt.wantLens {
					iov := wi.iovs[i]
					if len(iov) != len(wantFragLens) {
						t.Fatalf("items[%d]: got %d fragments, wanted %d", i, len(iov), len(wantFragLens))
					}
					for j, wantLen := range wantFragLens {
						if len(iov[j]) != wantLen {
							t.Errorf("items[%d][%d]: got len %d, want %d", i, j, len(iov[j]), wantLen)
						}
					}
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
		name string
		b    []byte
		gro  groDisablementFlags
		want groCandidateType
	}{
		{
			"tcp4",
			tcp4,
			0,
			tcp4GROCandidate,
		},
		{
			"tcp4 no support",
			tcp4,
			tcpGRODisabled,
			notGROCandidate,
		},
		{
			"tcp6",
			tcp6,
			0,
			tcp6GROCandidate,
		},
		{
			"tcp6 no support",
			tcp6,
			tcpGRODisabled,
			notGROCandidate,
		},
		{
			"udp4",
			udp4,
			0,
			udp4GROCandidate,
		},
		{
			"udp4 no support",
			udp4,
			udpGRODisabled,
			notGROCandidate,
		},
		{
			"udp6",
			udp6,
			0,
			udp6GROCandidate,
		},
		{
			"udp6 no support",
			udp6,
			udpGRODisabled,
			notGROCandidate,
		},
		{
			"udp4 too short",
			udp4TooShort,
			0,
			notGROCandidate,
		},
		{
			"udp6 too short",
			udp6TooShort,
			0,
			notGROCandidate,
		},
		{
			"tcp4 too short",
			tcp4TooShort,
			0,
			notGROCandidate,
		},
		{
			"tcp6 too short",
			tcp6TooShort,
			0,
			notGROCandidate,
		},
		{
			"invalid IP version",
			[]byte{0x00},
			0,
			notGROCandidate,
		},
		{
			"invalid IP header len",
			ip4InvalidHeaderLen,
			0,
			notGROCandidate,
		},
		{
			"ip4 invalid protocol",
			ip4InvalidProtocol,
			0,
			notGROCandidate,
		},
		{
			"ip6 invalid protocol",
			ip6InvalidProtocol,
			0,
			notGROCandidate,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := packetIsGROCandidate(tt.b, tt.gro); got != tt.want {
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
		{
			"coalesceUnavailable too many fragments",
			args{
				pkt:     udp4a[offset:],
				gsoSize: 100,
				item: udpGROItem{
					gsoSize:    100,
					iphLen:     20,
					outputIdx:  0,
					payloadLen: 100,
				},
				wi: groToWrite{iovs: [][][]byte{make([][]byte, maxScatterGatherFragments)}},
			},
			coalesceUnavailable,
		},
		{
			"coalesceUnavailable payload overflow",
			args{
				pkt:     udp4a[offset:],
				gsoSize: 100,
				item: udpGROItem{
					gsoSize:    100,
					iphLen:     20,
					outputIdx:  0,
					payloadLen: maxUint16 - 20 - 8,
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

	// Poison the virtioNetHdr region of pkts[0] so a missing clear() is detectable.
	table := newTCPGROTable()
	wi := newGROToWrite()
	idx := wi.appendIov(nil)
	for i := range wi.iovs[idx][iovVirtioNetHdrIdx] {
		wi.iovs[idx][iovVirtioNetHdrIdx][i] = 0xAB
	}
	wi.reset()
	if err := handleGRO(pkts, offset, table, newUDPGROTable(), 0, &wi); err != nil {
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

func Test_tcpPacketsCanCoalesce(t *testing.T) {
	tcp4a := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 100)

	type args struct {
		pkt     []byte
		iphLen  uint8
		tcphLen uint8
		seq     uint32
		pshSet  bool
		gsoSize uint16
		item    tcpGROItem
		wi      groToWrite
	}
	tests := []struct {
		name string
		args args
		want canCoalesce
	}{
		{
			"coalesceUnavailable too many fragments",
			args{
				pkt:     tcp4a[offset:],
				iphLen:  20,
				tcphLen: 20,
				seq:     200,
				pshSet:  false,
				gsoSize: 100,
				item: tcpGROItem{
					gsoSize:    100,
					iphLen:     20,
					tcphLen:    20,
					sentSeq:    100,
					outputIdx:  0,
					payloadLen: 100,
				},
				wi: groToWrite{iovs: [][][]byte{make([][]byte, maxScatterGatherFragments)}},
			},
			coalesceUnavailable,
		},
		{
			"coalesceUnavailable payload overflow",
			args{
				pkt:     tcp4a[offset:],
				iphLen:  20,
				tcphLen: 20,
				seq:     200,
				pshSet:  false,
				gsoSize: 100,
				item: tcpGROItem{
					gsoSize:    100,
					iphLen:     20,
					tcphLen:    20,
					sentSeq:    100,
					outputIdx:  0,
					payloadLen: maxUint16 - 20 - 20,
				},
				wi: groToWrite{iovs: [][][]byte{{make([]byte, virtioNetHdrLen), tcp4a[offset:]}}},
			},
			coalesceUnavailable,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tcpPacketsCanCoalesce(tt.args.pkt, tt.args.iphLen, tt.args.tcphLen, tt.args.seq, tt.args.pshSet, tt.args.gsoSize, tt.args.item, &tt.args.wi); got != tt.want {
				t.Errorf("tcpPacketsCanCoalesce() = %v, want %v", got, tt.want)
			}
		})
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
		if err := handleGRO(packets, offset, newTCPGROTable(), newUDPGROTable(), 0, &wi); err != nil {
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

func TestGROPrepend(t *testing.T) {
	last := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagPsh|header.TCPFlagAck, 80, 101)
	first := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1)
	wi := newGROToWrite()
	if err := handleGRO([][]byte{last, first}, offset, newTCPGROTable(), newUDPGROTable(), 0, &wi); err != nil {
		t.Fatal(err)
	}
	if len(wi.iovs) != 1 || len(wi.iovs[0]) != 3 {
		t.Fatal("expected a single, coalesced vector")
	}
	iov := wi.iovs[0]
	if &iov[1][0] != &first[offset] || &iov[2][0] != &last[offset+40] || iov[1][20+tcpFlagsOffset]&tcpFlagPSH == 0 {
		t.Fatal("prepend changed packet order or lost PSH")
	}
	wi.reset()
	if iov[1] != nil || iov[2] != nil {
		t.Fatal("retained payload after reset")
	}
}

func TestGROPreservesWindowUpdate(t *testing.T) {
	first := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 1)
	last := tcp4Packet(ip4PortA, ip4PortB, header.TCPFlagAck, 100, 101)
	// The second segment reopens the window with the same ACK.
	tcp := header.TCP(first[offset+20:])
	tcp.SetWindowSize(0)
	tcp.SetChecksum(0)
	ip := header.IPv4(first[offset:])
	pseudo := header.PseudoHeaderChecksum(unix.IPPROTO_TCP, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tcp)))
	tcp.SetChecksum(^tcp.CalculateChecksum(pseudo))
	for _, pair := range [][][]byte{{first, last}, {last, first}} {
		wi := newGROToWrite()
		if err := handleGRO(pair, offset, newTCPGROTable(), newUDPGROTable(), 0, &wi); err != nil {
			t.Fatal(err)
		}
		if len(wi.iovs) != 2 {
			t.Fatal("merged across a window update")
		}
	}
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
	tun := NativeTun{tunFile: w, tunRawConn: raw, vnetHdr: true, tcpGROTable: newTCPGROTable(), udpGROTable: newUDPGROTable(), toWrite: newGROToWrite()}
	packets := [][]byte{udp6Packet(ip6PortA, ip6PortB, 100), udp6Packet(ip6PortA, ip6PortB, 100)}
	n, err := tun.Write(packets, offset)
	if err != nil || n != virtioNetHdrLen+48+200 {
		t.Fatalf("coalesced write: %d, %v", n, err)
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		t.Fatal(err)
	}
	var hdr virtioNetHdr
	if err := hdr.decode(out); err != nil {
		t.Fatal(err)
	}
	want := virtioNetHdr{flags: unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, gsoType: unix.VIRTIO_NET_HDR_GSO_UDP_L4, hdrLen: 48, gsoSize: 100, csumStart: 40, csumOffset: 6}
	if hdr != want || binary.BigEndian.Uint16(out[offset+4:]) != 208 || binary.BigEndian.Uint16(out[offset+44:]) != 208 {
		t.Fatal("wrong virtio, IPv6 or UDP header")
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
	tun := NativeTun{tunFile: w, tunRawConn: raw, vnetHdr: true, tcpGROTable: newTCPGROTable(), udpGROTable: newUDPGROTable(), toWrite: newGROToWrite()}
	// A nonblocking write bigger than the pipe fits only a prefix.
	n, err := tun.Write([][]byte{make([]byte, size+offset)}, offset)
	if !errors.Is(err, io.ErrShortWrite) || n != 0 {
		t.Fatalf("short write: %d, %v", n, err)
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
	tun := NativeTun{tunFile: w, tunRawConn: notifyBlockedWrite{raw, blocked}, vnetHdr: true, tcpGROTable: newTCPGROTable(), udpGROTable: newUDPGROTable(), toWrite: newGROToWrite()}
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
