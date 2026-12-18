// lx:begin accept-advertised-edge (port of google/gvisor c03e81540d50)

package tcp

import (
	"testing"

	"github.com/sagernet/gvisor/pkg/tcpip/seqnum"
)

// TestAcceptableKeepsAdvertisedEdge pins the receive window used by the
// acceptability test to the furthest edge already advertised (RcvAcc).
//
// The receiver advertised 256 bytes with a window scale of 8, then consumed
// 192 of them. The remaining 64 bytes round down to a zero window, but the
// peer may already have sent up to the old edge and acknowledges with its
// SND.NXT. Rejecting that ACK as out of window leaves the local sender
// without acknowledgments while its receive window stays closed.
func TestAcceptableKeepsAdvertisedEdge(t *testing.T) {
	const rcvNxt = seqnum.Value(1000)
	r := &receiver{
		TCPReceiverState: TCPReceiverState{
			RcvNxt:      rcvNxt,
			RcvAcc:      rcvNxt.Add(64),
			RcvWndScale: 8,
		},
		rcvWnd: 64,
	}
	tests := []struct {
		name   string
		seq    seqnum.Value
		length seqnum.Size
		want   bool
	}{
		{name: "pure ACK at the next expected byte", seq: rcvNxt, want: true},
		{name: "pure ACK inside the advertised edge", seq: rcvNxt.Add(16), want: true},
		{name: "data inside the advertised edge", seq: rcvNxt, length: 16, want: true},
		{name: "pure ACK past the advertised edge", seq: rcvNxt.Add(66), want: false},
		{name: "data past the advertised edge", seq: rcvNxt.Add(65), length: 16, want: false},
		{name: "data already received", seq: rcvNxt - 32, length: 16, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := r.acceptable(tc.seq, tc.length); got != tc.want {
				t.Fatalf("acceptable(RcvNxt%+d, %d) = %t, want %t", int32(tc.seq-rcvNxt), tc.length, got, tc.want)
			}
		})
	}
}

// lx:end accept-advertised-edge
