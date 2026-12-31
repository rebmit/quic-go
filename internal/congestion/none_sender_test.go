package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestNoneSender(t *testing.T) {
	s := NewNoneSender(protocol.InitialPacketSize)
	now := monotime.Time(time.Second)

	require.Zero(t, s.TimeUntilSend())
	require.True(t, s.HasPacingBudget(now))
	require.Equal(t, protocol.MaxCongestionWindowPackets*protocol.ByteCount(protocol.InitialPacketSize), s.GetCongestionWindow())

	// Remains sendable even when bytesInFlight exceeds cwnd and after losses.
	s.OnPacketSent(now, 1, protocol.InitialPacketSize, true)
	s.OnCongestionEvent(1)
	s.OnECNCongestionEvent(1, 5, now)
	require.True(t, s.CanSend(s.GetCongestionWindow()*2))
	require.Zero(t, s.TimeUntilSend())
	require.True(t, s.HasPacingBudget(now))

	// Updating max datagram size scales the reported cwnd.
	s.SetMaxDatagramSize(1400)
	require.Equal(t, protocol.MaxCongestionWindowPackets*protocol.ByteCount(1400), s.GetCongestionWindow())
}
