/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 * Copyright (c) Tailscale Inc & contributors
 */

package device

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

func TestPacketBufRefCount(t *testing.T) {
	var cleanups atomic.Int32
	buf := newPacketBuf(0, func(buf *packetBuf) {
		cleanups.Add(1)
	})
	if buf.refCount.Load() != 0 {
		t.Fatalf("buf.refCount initialized nonzero: %d", buf.refCount.Load())
	}
	buf.incRef()
	buf.incRef()
	if buf.refCount.Load() != 2 {
		t.Fatalf("buf.refCount = %d, want 2", buf.refCount.Load())
	}
	buf.decRef()
	if got := cleanups.Load(); got != 0 {
		t.Fatalf("cleanup count after first decRef = %d, want 0", got)
	}
	buf.decRef()
	if cleanups.Load() != 1 {
		t.Fatalf("cleanup count = %d, want 1", cleanups.Load())
	}
	if got := buf.refCount.Load(); got != 0 {
		t.Fatalf("final ref count = %d, want 0", got)
	}
}

func TestPacketBufRefCountUnderflow(t *testing.T) {
	var cleanups atomic.Int32
	buf := newPacketBuf(0, func(*packetBuf) {
		cleanups.Add(1)
	})

	defer func() {
		if recover() == nil {
			t.Fatal("decRef did not panic on underflow")
		}
		if got := cleanups.Load(); got != 0 {
			t.Fatalf("cleanup count = %d, want 0", got)
		}
	}()

	buf.decRef()
}

func TestGetPacketBufOwnsReference(t *testing.T) {
	device := new(Device)
	device.pool.packetBufs = NewWaitPool(0, func() any {
		return newPacketBuf(0, func(buf *packetBuf) {
			device.pool.packetBufs.Put(buf)
		})
	})

	buf := device.getPacketBuf()
	if got := buf.refCount.Load(); got != 1 {
		t.Fatalf("buf.refCount = %d, want 1", got)
	}
	buf.decRef()
}

type batchTUN struct {
	fakeTUNDeviceSized
	batch [][]byte
}

func (b *batchTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	clear(slab) // A later read must not overwrite a packet still staged for a peer.
	if b.batch == nil {
		return 0, os.ErrClosed
	}
	offset := tun.ReadPacketSpacing
	for i, data := range b.batch {
		packets[i] = tun.ReadPacket{Offset: offset, Size: copy(slab[offset:], data)}
		offset += len(data) + tun.ReadPacketSpacing
	}
	n := len(b.batch)
	b.batch = nil
	return n, tun.ErrTooManySegments // The returned prefix is still valid.
}

func TestSharedStagedPacketLifetime(t *testing.T) {
	d := &Device{log: NewLogger(LogLevelSilent, "")}
	reader := &batchTUN{fakeTUNDeviceSized: fakeTUNDeviceSized{size: 2}}
	d.tun.device = reader
	d.net.bind = &fakeBindSized{size: 2}
	d.PopulatePools()
	// Let the reader exit after the batch without starting senders.
	d.state.state.Store(uint32(deviceStateClosed))
	d.state.stopping.Add(1)
	d.queue.encryption = &outboundQueue{}
	d.queue.encryption.wg.Add(1)
	var peers [2]Peer
	for i := range peers {
		p := &peers[i]
		p.device = d
		p.isRunning.Store(true)
		p.queue.staged = make(chan *QueueOutboundElementsContainer, 1)
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		d.allowedips.Insert(netip.PrefixFrom(ip, 32), p)
		packet := make([]byte, 1200)
		packet[0] = 0x45
		copy(packet[IPv4offsetDst:], ip.AsSlice())
		reader.batch = append(reader.batch, packet)
	}
	want := reader.batch
	d.RoutineReadFromTUN()
	var shared *packetBuf
	for i := range peers {
		q := peers[i].queue.staged
		if len(q) != 1 {
			t.Fatalf("expected one batch for peer %d", i)
		}
		batch := <-q
		if len(batch.elems) != 1 {
			t.Fatalf("peer %d staged %d packets, want 1", i, len(batch.elems))
		}
		elem := batch.elems[0]
		if len(elem.buffer.slab) != batchingSlabSize || !bytes.Equal(elem.packet, want[i]) {
			t.Fatalf("wrong slab or packet for peer %d", i)
		}
		if i == 0 {
			shared = elem.buffer
		} else if shared != elem.buffer {
			t.Fatal("packets from the same read did not share storage")
		}
		q <- batch
	}
	peers[0].StagePackets(d.GetOutboundElementsContainer()) // Evict only the first packet.
	peers[0].FlushStagedPackets()
	if got := shared.refCount.Load(); got != 1 {
		t.Fatalf("references after eviction = %d, want 1", got)
	}
	peers[1].FlushStagedPackets()
	if got := shared.refCount.Load(); got != 0 {
		t.Fatalf("references after flush = %d, want 0", got)
	}
}

func TestHandshakeBatchOverflow(t *testing.T) {
	d := &Device{log: NewLogger(LogLevelSilent, "")}
	d.tun.device = &fakeTUNDeviceSized{size: 1}
	d.net.bind = &fakeBindSized{size: 2}
	d.PopulatePools()
	d.queue.handshake = &handshakeQueue{c: make(chan QueueHandshakeElement, 1)}
	d.queue.encryption = &outboundQueue{}
	d.queue.decryption = &inboundQueue{}
	d.queue.handshake.wg.Add(1)
	d.queue.encryption.wg.Add(1)
	d.queue.decryption.wg.Add(1)
	d.net.stopping.Add(1)
	read := false
	d.RoutineReceiveIncoming(2, func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		if read {
			return 0, net.ErrClosed
		}
		read = true
		for i := range packets {
			packets[i] = conn.ReceivedPacket{Offset: i * MessageCookieReplySize, Size: MessageCookieReplySize}
			binary.LittleEndian.PutUint32(packets[i].Bytes(slab), MessageCookieReplyType)
		}
		return len(packets), nil
	})
	if got := len(d.queue.handshake.c); got != 1 {
		t.Fatalf("queued handshakes = %d, want 1", got)
	}
	queued := <-d.queue.handshake.c
	if got := queued.buffer.refCount.Load(); got != 1 {
		t.Fatalf("references after dropping the second handshake = %d, want 1", got)
	}
	d.queue.handshake.c <- queued
	close(d.queue.handshake.c)
	d.RoutineHandshake(0)
	if got := queued.buffer.refCount.Load(); got != 0 {
		t.Fatalf("references after processing the first handshake = %d, want 0", got)
	}
}
