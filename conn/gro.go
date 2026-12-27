/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 * Copyright (c) Tailscale Inc & contributors
 */

package conn

import (
	"io"
	"net"
	"runtime"

	"golang.org/x/net/ipv6"
)

// GROReceiveFunc receives a batch of UDP datagrams into storage. The first n
// packets are disjoint views of storage. Their lifetime is the caller's to
// manage. Supply IdealBatchSize packet and endpoint slots and space for two
// maximum-size datagrams. As with ReceiveFunc, use one reader per socket.
type GROReceiveFunc func(storage []byte, packets [][]byte, eps []Endpoint) (n int, err error)

const (
	maxDatagramSize = 1<<16 - 1
	groBatchSize    = IdealBatchSize / udpSegmentMaxDatagrams
)

// GROReceiver returns a zero-copy alternative to the receive function at
// index in the most recent Open result. It returns nil for sockets without
// receive offload. Like the original function, it expires on Close.
func (s *StdNetBind) GROReceiver(index int) GROReceiveFunc {
	if runtime.GOOS != "linux" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ipv4PC != nil {
		if index == 0 && s.ipv4RxOffload {
			return newGROReceiver(s.ipv4PC)
		}
		index--
	}
	if index == 0 && s.ipv6PC != nil && s.ipv6RxOffload {
		return newGROReceiver(s.ipv6PC)
	}
	return nil
}

func newGROReceiver(reader batchReader) GROReceiveFunc {
	msgs := make([]ipv6.Message, groBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make(net.Buffers, 1)
		msgs[i].OOB = make([]byte, stickyControlSize+gsoControlSize)
	}
	return func(storage []byte, packets [][]byte, eps []Endpoint) (int, error) {
		if len(storage) < groBatchSize*maxDatagramSize || len(packets) < IdealBatchSize || len(eps) < IdealBatchSize {
			return 0, io.ErrShortBuffer
		}
		for i := range msgs {
			start := i * maxDatagramSize
			end := start + maxDatagramSize
			msgs[i].Buffers[0] = storage[start:end:end]
		}
		n, err := reader.ReadBatch(msgs, 0)
		if err != nil {
			return 0, err
		}
		return splitGRO(msgs[:n], packets, eps, getGSOSize)
	}
}

// Adapted from tailscale/wireguard-go at a5278373c5e5. Clip capacity at each
// segment boundary so an in-place consumer cannot overwrite the next packet.
func splitGRO(msgs []ipv6.Message, packets [][]byte, eps []Endpoint, getGSO getGSOFunc) (n int, err error) {
	for _, msg := range msgs {
		if msg.N == 0 {
			continue
		}
		if msg.N < 0 || msg.N > len(msg.Buffers[0]) || msg.NN < 0 || msg.NN > len(msg.OOB) {
			return 0, io.ErrShortBuffer
		}
		control := msg.OOB[:msg.NN]
		size, err := getGSO(control)
		if err != nil {
			return 0, err
		}
		if size == 0 {
			size = msg.N
		}
		count := (msg.N + size - 1) / size
		if count > len(packets)-n || count > len(eps)-n {
			return 0, io.ErrShortBuffer
		}
		// Peers sharing a UDP tuple can clear their sticky sources independently.
		ep := StdNetEndpoint{AddrPort: msg.Addr.(*net.UDPAddr).AddrPort()}
		getSrcFromControl(control, &ep)
		endpoints := make([]StdNetEndpoint, count)
		for j := range endpoints {
			start := j * size
			end := min(start+size, msg.N)
			packets[n] = msg.Buffers[0][start:end:end]
			endpoints[j] = ep
			eps[n] = &endpoints[j]
			n++
		}
	}
	return n, nil
}
