// lx:begin accept-advertised-edge

package tcp

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/seqnum"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/waiter"
)

var (
	lxLocalAddr = tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	lxPeerAddr  = tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
)

const (
	lxLocalPort = 80
	lxPeerPort  = 40000
)

// lxPeer drives one connection from the remote side with handcrafted segments.
type lxPeer struct {
	t   *testing.T
	ch  *channel.Endpoint
	seq seqnum.Value
}

func (p *lxPeer) send(seq, ack seqnum.Value, flags header.TCPFlags, payload []byte) {
	p.t.Helper()
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     lxPeerAddr,
		DstAddr:     lxLocalAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    lxPeerPort,
		DstPort:    lxLocalPort,
		SeqNum:     uint32(seq),
		AckNum:     uint32(ack),
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	copy(tcp[header.TCPMinimumSize:], payload)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer pkt.DecRef()
	p.ch.InjectInbound(ipv4.ProtocolNumber, pkt)
}

// recv returns the next outbound TCP header and payload length.
func (p *lxPeer) recv() (header.TCP, int) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pkt := p.ch.ReadContext(ctx)
	if pkt == nil {
		p.t.Fatal("no outbound segment")
	}
	defer pkt.DecRef()
	b := stack.PayloadSince(pkt.NetworkHeader())
	defer b.Release()
	raw := append([]byte(nil), b.AsSlice()...)
	ip := header.IPv4(raw)
	tcp := header.TCP(ip.Payload())
	return tcp, len(tcp.Payload())
}

func lxEventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func lxLocked[T any](ep *Endpoint, f func() T) T {
	ep.LockUser()
	defer ep.UnlockUser()
	return f()
}

// TestHalfCloseAtClosedWindowKeepsAckProgress covers a FIN that arrives when
// the receive window is exhausted. The FIN consumes a sequence number past the
// advertised edge; ACKs for the still-open direction must keep advancing
// SndUna, while data beyond the closed window is still rejected.
func TestHalfCloseAtClosedWindowKeepsAckProgress(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	ch := channel.New(256, 1500, "")
	ch.LinkEPCapabilities |= stack.CapabilityRXChecksumOffload
	if err := s.CreateNIC(1, ch); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: lxLocalAddr.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	var wq waiter.Queue
	listener, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer listener.Close()
	// The smallest receive buffer makes the window easy to exhaust.
	listener.SocketOptions().SetReceiveBufferSize(1, true)
	if err := listener.Bind(tcpip.FullAddress{Port: lxLocalPort}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	if err := listener.Listen(1); err != nil {
		t.Fatalf("Listen: %s", err)
	}

	p := &lxPeer{t: t, ch: ch, seq: 1000}
	p.send(p.seq, 0, header.TCPFlagSyn, nil)
	synAck, _ := p.recv()
	if !synAck.Flags().Contains(header.TCPFlagSyn | header.TCPFlagAck) {
		t.Fatalf("handshake reply flags = %s, want SYN|ACK", synAck.Flags())
	}
	p.seq++
	localNxt := seqnum.Value(synAck.SequenceNumber()) + 1
	p.send(p.seq, localNxt, header.TCPFlagAck, nil)

	var accepted tcpip.Endpoint
	lxEventually(t, "the connection is accepted", func() bool {
		var aerr tcpip.Error
		accepted, _, aerr = listener.Accept(nil)
		return aerr == nil
	})
	defer accepted.Close()
	ep := accepted.(*Endpoint)

	// Unacknowledged data in the direction that stays open.
	if _, err := accepted.Write(bytes.NewReader(make([]byte, 32)), tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Write: %s", err)
	}
	data, n := p.recv()
	if n != 32 {
		t.Fatalf("outbound payload = %d bytes, want 32", n)
	}
	wnd := int(data.WindowSize())

	// Fill the receive window without reading until it closes.
	for i := 0; wnd > 0; i++ {
		if i > 64 {
			t.Fatal("receive window did not close")
		}
		chunk := min(wnd, 512)
		p.send(p.seq, localNxt, header.TCPFlagAck, make([]byte, chunk))
		p.seq = p.seq.Add(seqnum.Size(chunk))
		ack, _ := p.recv()
		wnd = int(ack.WindowSize())
	}
	lxEventually(t, "the peer's data is consumed", func() bool {
		return lxLocked(ep, func() bool { return ep.rcv.RcvNxt == p.seq })
	})

	// Data beyond the closed window is rejected.
	p.send(p.seq, localNxt, header.TCPFlagAck, make([]byte, 10))
	if dup, _ := p.recv(); seqnum.Value(dup.AckNumber()) != p.seq {
		t.Fatalf("ACK for out-of-window data = %d, want %d", dup.AckNumber(), p.seq)
	}
	if got := lxLocked(ep, func() seqnum.Value { return ep.rcv.RcvNxt }); got != p.seq {
		t.Fatalf("RcvNxt after out-of-window data = %d, want %d", got, p.seq)
	}

	// Half-close at the closed window, then acknowledge the local data.
	p.send(p.seq, localNxt, header.TCPFlagAck|header.TCPFlagFin, nil)
	p.seq++
	if finAck, _ := p.recv(); seqnum.Value(finAck.AckNumber()) != p.seq {
		t.Fatalf("FIN acknowledged up to %d, want %d", finAck.AckNumber(), p.seq)
	}
	p.send(p.seq, localNxt.Add(32), header.TCPFlagAck, nil)
	lxEventually(t, "SndUna covers the acknowledged data", func() bool {
		return lxLocked(ep, func() bool { return ep.snd.SndUna == localNxt.Add(32) })
	})
}

// lx:end accept-advertised-edge
