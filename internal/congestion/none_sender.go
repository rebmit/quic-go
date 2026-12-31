package congestion

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// noneSender disables dynamic congestion control and pacing, using a fixed
// maximum congestion window (similar to Cloudflare quiche's
// congestion_window_unchecked). Intended for L3 IP tunnels (RFC 9484
// CONNECT-IP over QUIC DATAGRAM) where inner flows run their own end-to-end
// congestion control.
type noneSender struct {
	maxDatagramSize protocol.ByteCount
}

var _ SendAlgorithm = &noneSender{}

// NewNoneSender creates a congestion controller that does not throttle sends.
func NewNoneSender(initialMaxDatagramSize protocol.ByteCount) *noneSender {
	return &noneSender{maxDatagramSize: initialMaxDatagramSize}
}

func (c *noneSender) TimeUntilSend() monotime.Time                                     { return 0 }
func (c *noneSender) HasPacingBudget(monotime.Time) bool                               { return true }
func (c *noneSender) CanSend(protocol.ByteCount) bool                                  { return true }
func (c *noneSender) MaybeExitSlowStart()                                              {}
func (c *noneSender) OnCongestionEvent(protocol.PacketNumber)                          {}
func (c *noneSender) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}
func (c *noneSender) OnSpuriousLoss(protocol.PacketNumber)                             {}

func (c *noneSender) OnPacketSent(monotime.Time, protocol.PacketNumber, protocol.ByteCount, bool) {}
func (c *noneSender) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount, monotime.Time) {
}

func (c *noneSender) GetCongestionWindow() protocol.ByteCount {
	return protocol.MaxCongestionWindowPackets * c.maxDatagramSize
}

func (c *noneSender) SetMaxDatagramSize(s protocol.ByteCount) {
	c.maxDatagramSize = s
}
