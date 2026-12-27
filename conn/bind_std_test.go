package conn

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/net/ipv6"
)

func TestStdNetBindReceiveFuncAfterClose(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	fns, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	bind.Close()
	bufs := make([][]byte, 1)
	bufs[0] = make([]byte, 1)
	sizes := make([]int, 1)
	eps := make([]Endpoint, 1)
	for _, fn := range fns {
		// The ReceiveFuncs must not access conn-related fields on StdNetBind
		// unguarded. Close() nils the conn-related fields resulting in a panic
		// if they violate the mutex.
		fn(bufs, sizes, eps)
	}
}

func mockSetGSOSize(control *[]byte, gsoSize uint16) {
	*control = (*control)[:cap(*control)]
	binary.LittleEndian.PutUint16(*control, gsoSize)
}

func Test_coalesceMessages(t *testing.T) {
	many := make([][]byte, udpSegmentMaxDatagrams+1)
	for i := range many {
		many[i] = []byte{byte(i)}
	}
	cases := []struct {
		name     string
		buffs    [][]byte
		wantLens []int
		wantGSO  []int
	}{
		{
			name: "one message no coalesce",
			buffs: [][]byte{
				make([]byte, 1, 1),
			},
			wantLens: []int{1},
			wantGSO:  []int{0},
		},
		{
			name: "two messages equal len coalesce",
			buffs: [][]byte{
				make([]byte, 1, 2),
				make([]byte, 1, 1),
			},
			wantLens: []int{2},
			wantGSO:  []int{1},
		},
		{
			name: "two messages unequal len coalesce",
			buffs: [][]byte{
				make([]byte, 2, 3),
				make([]byte, 1, 1),
			},
			wantLens: []int{3},
			wantGSO:  []int{2},
		},
		{
			name: "three messages second unequal len coalesce",
			buffs: [][]byte{
				make([]byte, 2, 3),
				make([]byte, 1, 1),
				make([]byte, 2, 2),
			},
			wantLens: []int{3, 2},
			wantGSO:  []int{2, 0},
		},
		{
			name: "three messages limited cap coalesce",
			buffs: [][]byte{
				make([]byte, 2, 4),
				make([]byte, 2, 2),
				make([]byte, 2, 2),
			},
			wantLens: []int{6},
			wantGSO:  []int{2},
		},
		{
			name: "payload limit includes every vector",
			buffs: [][]byte{
				make([]byte, 24000),
				make([]byte, 24000),
				make([]byte, 24000),
			},
			wantLens: []int{48000, 24000},
			wantGSO:  []int{24000, 0},
		},
		{
			name:     "datagram limit",
			buffs:    many,
			wantLens: []int{udpSegmentMaxDatagrams, 1},
			wantGSO:  []int{1, 0},
		},
		{
			name:     "empty datagram stays separate",
			buffs:    [][]byte{{1}, {}, {2}},
			wantLens: []int{1, 0, 1},
			wantGSO:  []int{0, 0, 0},
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			addr := &net.UDPAddr{
				IP:   net.ParseIP("127.0.0.1").To4(),
				Port: 1,
			}
			msgs := make([]ipv6.Message, len(tt.buffs))
			for i := range msgs {
				msgs[i].Buffers = make([][]byte, 1)
				msgs[i].OOB = make([]byte, 0, 2)
			}
			got := coalesceMessages(addr, &StdNetEndpoint{AddrPort: addr.AddrPort()}, tt.buffs, msgs, mockSetGSOSize)
			if got != len(tt.wantLens) {
				t.Fatalf("got len %d want: %d", got, len(tt.wantLens))
			}
			next := 0
			for i := 0; i < got; i++ {
				if msgs[i].Addr != addr {
					t.Errorf("msgs[%d].Addr != passed addr", i)
				}
				gotLen := 0
				for _, part := range msgs[i].Buffers {
					if next >= len(tt.buffs) || len(part) != len(tt.buffs[next]) ||
						len(part) > 0 && &part[0] != &tt.buffs[next][0] {
						t.Fatalf("unexpected iovec for datagram %d", next)
					}
					next++
					gotLen += len(part)
				}
				if gotLen != tt.wantLens[i] {
					t.Errorf("msgs[%d] payload length %d != %d", i, gotLen, tt.wantLens[i])
				}
				gotGSO, err := mockGetGSOSize(msgs[i].OOB)
				if err != nil {
					t.Fatalf("msgs[%d] getGSOSize err: %v", i, err)
				}
				if gotGSO != tt.wantGSO[i] {
					t.Errorf("msgs[%d] gsoSize %d != %d", i, gotGSO, tt.wantGSO[i])
				}
			}
			if next != len(tt.buffs) {
				t.Fatalf("got %d datagrams, want %d", next, len(tt.buffs))
			}
		})
	}
}

type partialBatchWriter struct{}

func (partialBatchWriter) WriteBatch(msgs []ipv6.Message, flags int) (int, error) {
	if len(msgs) == 2 {
		return 1, nil
	}
	return -1, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmmsg", syscall.EIO)}
}

func TestGSOMessageReuse(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 1}
	ep := &StdNetEndpoint{AddrPort: addr.AddrPort()}
	bufs := [][]byte{{1, 2}, {3, 4}, {5}, {6, 7}, {8, 9}}
	bind := NewStdNetBind().(*StdNetBind)
	msgs := (*bind.getMessages())[:len(bufs)]
	for i := range msgs {
		msgs[i].OOB = make([]byte, 0, 2)
	}
	n := coalesceMessages(addr, ep, bufs, msgs, mockSetGSOSize)
	if n != 2 || len(msgs[0].Buffers) != 3 || len(msgs[1].Buffers) != 2 {
		t.Fatal("expected two coalesced messages")
	}
	sent, err := writeBatch(partialBatchWriter{}, msgs[:n])
	if sent != 1 || !errors.Is(err, syscall.EIO) {
		t.Fatalf("writeBatch = (%d, %v), want (1, EIO)", sent, err)
	}
	if runtime.GOOS == "linux" && (!errShouldDisableUDPGSO(err) || errShouldDisableUDPGSO(os.NewSyscallError("sendmmsg", syscall.EINVAL))) {
		t.Fatal("unexpected GSO fallback decision")
	}
	vectors := [][][]byte{msgs[0].Buffers, msgs[1].Buffers}
	retry := retryGSO(bufs, msgs[:n], sent)
	if len(retry) != 2 || &retry[0][0] != &bufs[3][0] || &retry[1][0] != &bufs[4][0] {
		t.Fatal("retry must contain only the two unsent datagrams")
	}
	for _, group := range vectors {
		for _, v := range group {
			if v != nil {
				t.Fatal("reset retained packet buffer")
			}
		}
	}
	// A retry must send exactly one original datagram per message.
	for i := range retry {
		msg := &msgs[i]
		if len(msg.Buffers) != 1 || len(msg.OOB) != 0 || msg.Addr != nil {
			t.Fatalf("message %d retained GSO state", i)
		}
		msg.Buffers[0] = retry[i]
	}
	resetSendMessages(msgs)
	for i := range msgs {
		if msgs[i].Buffers[0] != nil {
			t.Fatalf("message %d retained retry buffer", i)
		}
	}
}

func mockGetGSOSize(control []byte) (int, error) {
	if len(control) < 2 {
		return 0, nil
	}
	return int(binary.LittleEndian.Uint16(control)), nil
}

func Test_splitCoalescedMessages(t *testing.T) {
	newMsg := func(n, gso int) ipv6.Message {
		msg := ipv6.Message{
			Buffers: [][]byte{make([]byte, 1<<16-1)},
			N:       n,
			OOB:     make([]byte, 2),
		}
		binary.LittleEndian.PutUint16(msg.OOB, uint16(gso))
		if gso > 0 {
			msg.NN = 2
		}
		return msg
	}

	cases := []struct {
		name        string
		msgs        []ipv6.Message
		firstMsgAt  int
		wantNumEval int
		wantMsgLens []int
		wantErr     bool
	}{
		{
			name: "second last split last empty",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(3, 1),
				newMsg(0, 0),
			},
			firstMsgAt:  2,
			wantNumEval: 3,
			wantMsgLens: []int{1, 1, 1, 0},
			wantErr:     false,
		},
		{
			name: "second last no split last empty",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(0, 0),
			},
			firstMsgAt:  2,
			wantNumEval: 1,
			wantMsgLens: []int{1, 0, 0, 0},
			wantErr:     false,
		},
		{
			name: "second last no split last no split",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(1, 0),
			},
			firstMsgAt:  2,
			wantNumEval: 2,
			wantMsgLens: []int{1, 1, 0, 0},
			wantErr:     false,
		},
		{
			name: "second last no split last split",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(3, 1),
			},
			firstMsgAt:  2,
			wantNumEval: 4,
			wantMsgLens: []int{1, 1, 1, 1},
			wantErr:     false,
		},
		{
			name: "second last split last split",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(2, 1),
				newMsg(2, 1),
			},
			firstMsgAt:  2,
			wantNumEval: 4,
			wantMsgLens: []int{1, 1, 1, 1},
			wantErr:     false,
		},
		{
			name: "second last no split last split overflow",
			msgs: []ipv6.Message{
				newMsg(0, 0),
				newMsg(0, 0),
				newMsg(1, 0),
				newMsg(4, 1),
			},
			firstMsgAt:  2,
			wantNumEval: 4,
			wantMsgLens: []int{1, 1, 1, 1},
			wantErr:     true,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got, err := splitCoalescedMessages(tt.msgs, 2, mockGetGSOSize)
			if err != nil && !tt.wantErr {
				t.Fatalf("err: %v", err)
			}
			if got != tt.wantNumEval {
				t.Fatalf("got to eval: %d want: %d", got, tt.wantNumEval)
			}
			for i, msg := range tt.msgs {
				if msg.N != tt.wantMsgLens[i] {
					t.Fatalf("msg[%d].N: %d want: %d", i, msg.N, tt.wantMsgLens[i])
				}
			}
		})
	}
}
