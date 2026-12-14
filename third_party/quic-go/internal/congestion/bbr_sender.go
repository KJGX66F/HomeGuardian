package congestion

// BBRv1-style congestion control (HomeGuardian v49 local fork patch).
//
// quic-go upstream ships Reno only; on high-RTT lossy paths (WARP MASQUE
// endpoints at ~700ms handshake RTT from mainland networks) Reno/CUBIC
// cut the window on every loss and throughput collapses. BBR instead
// models bottleneck bandwidth and min RTT and paces at gain*BW, ignoring
// isolated loss. This is a compact BBRv1 implementation against the
// existing SendAlgorithm interface:
//   - delivery-rate samples from ACKs, max-filtered over ~10 rounds
//   - Startup (gain 2.89) until bandwidth plateaus, then Drain, then
//     ProbeBW gain cycle [1.25 0.75 1 1 1 1 1 1], one phase per minRTT
//   - cwnd = 2 * BW * minRTT (min 4 packets), pacing via existing pacer
// License: MIT, same as quic-go (see ../../LICENSE).

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlogwriter"
)

const (
	bbrStartupGain   = 2.89
	bbrDrainGain     = 1.0 / 2.89
	bbrCwndGain      = 2.0
	bbrMinCwndPkts   = 4
	bbrInitialCwnd   = 32
	bbrBWFilterRound = 10
)

var bbrProbeGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
)

type bbrSent struct {
	sentTime monotime.Time
	bytes    protocol.ByteCount
}

type bbrSender struct {
	rttStats *utils.RTTStats
	pacer    *pacer

	maxDatagramSize protocol.ByteCount
	cwnd            protocol.ByteCount

	mode       bbrMode
	probeIdx   int
	phaseStart monotime.Time

	// bandwidth estimation
	bwEstimate   bandwidth // max-filtered delivery rate
	bwSamples    [bbrBWFilterRound]bandwidth
	bwSampleIdx  int
	roundStart   protocol.PacketNumber
	largestSent  protocol.PacketNumber
	largestAcked protocol.PacketNumber
	roundCount   int

	// delivery accounting for rate samples
	sent         map[protocol.PacketNumber]bbrSent
	delivered    protocol.ByteCount
	ackStamp     monotime.Time // last ACK time
	ackDelivered protocol.ByteCount

	// startup plateau detection
	fullBW       bandwidth
	fullBWRounds int

	qlogger qlogwriter.Recorder
}

var _ SendAlgorithm = &bbrSender{}

// NewBBRSender makes a new BBR sender (replaces Reno in this fork).
func NewBBRSender(
	rttStats *utils.RTTStats,
	initialMaxDatagramSize protocol.ByteCount,
	qlogger qlogwriter.Recorder,
) *bbrSender {
	return &bbrSender{
		rttStats:        rttStats,
		pacer:           newPacer(initialMaxDatagramSize),
		maxDatagramSize: initialMaxDatagramSize,
		cwnd:            bbrInitialCwnd * initialMaxDatagramSize,
		mode:            bbrStartup,
		largestSent:     protocol.InvalidPacketNumber,
		largestAcked:    protocol.InvalidPacketNumber,
		roundStart:      protocol.InvalidPacketNumber,
		sent:            make(map[protocol.PacketNumber]bbrSent),
		qlogger:         qlogger,
	}
}

func (c *bbrSender) pacingGain() float64 {
	switch c.mode {
	case bbrStartup:
		return bbrStartupGain
	case bbrDrain:
		return bbrDrainGain
	default:
		return bbrProbeGains[c.probeIdx%len(bbrProbeGains)]
	}
}

func (c *bbrSender) pacingRate() bandwidth {
	if c.bwEstimate == 0 {
		// No sample yet: pace at initial window per smoothed RTT.
		rtt := c.rttStats.SmoothedRTT()
		if rtt <= 0 {
			rtt = 100 * time.Millisecond
		}
		return bandwidth(float64(bandwidthFromDelta(c.cwnd, rtt)) * bbrStartupGain)
	}
	return bandwidth(float64(c.bwEstimate) * c.pacingGain())
}

func (c *bbrSender) TimeUntilSend() monotime.Time {
	return c.pacer.TimeUntilSend(c.pacingRate())
}

func (c *bbrSender) HasPacingBudget(now monotime.Time) bool {
	return c.pacer.Budget(now, c.pacingRate()) >= c.maxDatagramSize
}

func (c *bbrSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < c.cwnd
}

func (c *bbrSender) GetCongestionWindow() protocol.ByteCount {
	return c.cwnd
}

func (c *bbrSender) MaybeExitSlowStart() {}

func (c *bbrSender) OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	c.pacer.SentPacket(sentTime, bytes, c.pacingRate())
	if !isRetransmittable {
		return
	}
	if packetNumber > c.largestSent {
		c.largestSent = packetNumber
	}
	c.sent[packetNumber] = bbrSent{sentTime: sentTime, bytes: bytes}
	// Bound memory: drop entries far behind the largest acked.
	if len(c.sent) > 20000 {
		for pn := range c.sent {
			if pn < c.largestAcked {
				delete(c.sent, pn)
			}
		}
	}
}

func (c *bbrSender) OnPacketAcked(ackedPacketNumber protocol.PacketNumber, priorInFlight protocol.ByteCount) {
	now := monotime.Now()
	if ackedPacketNumber > c.largestAcked {
		c.largestAcked = ackedPacketNumber
	}
	var ackedBytes protocol.ByteCount
	if s, ok := c.sent[ackedPacketNumber]; ok {
		ackedBytes = s.bytes
		delete(c.sent, ackedPacketNumber)
	}
	if ackedBytes == 0 {
		ackedBytes = c.maxDatagramSize
	}
	c.delivered += ackedBytes

	// Delivery-rate sample: bytes acked since last sample / elapsed.
	if !c.ackStamp.IsZero() {
		delta := now.Sub(c.ackStamp)
		if delta >= time.Millisecond {
			rate := bandwidthFromDelta(c.delivered-c.ackDelivered, delta)
			c.updateBW(rate)
			c.ackStamp = now
			c.ackDelivered = c.delivered
		}
	} else {
		c.ackStamp = now
		c.ackDelivered = c.delivered
	}

	// Round tracking: a round ends when an ACK covers roundStart.
	if c.roundStart == protocol.InvalidPacketNumber || ackedPacketNumber > c.roundStart {
		c.roundStart = c.largestSent
		c.roundCount++
		c.onRoundEnd(now, priorInFlight)
	}
	c.updateCwnd()
}

func (c *bbrSender) updateBW(rate bandwidth) {
	if rate == 0 {
		return
	}
	c.bwSamples[c.bwSampleIdx%bbrBWFilterRound] = rate
	c.bwSampleIdx++
	var maxBW bandwidth
	for _, s := range c.bwSamples {
		if s > maxBW {
			maxBW = s
		}
	}
	c.bwEstimate = maxBW
}

func (c *bbrSender) onRoundEnd(now monotime.Time, priorInFlight protocol.ByteCount) {
	switch c.mode {
	case bbrStartup:
		// Exit startup when BW growth plateaus (<25% for 3 rounds).
		if c.bwEstimate >= bandwidth(float64(c.fullBW)*1.25) {
			c.fullBW = c.bwEstimate
			c.fullBWRounds = 0
		} else {
			c.fullBWRounds++
			if c.fullBWRounds >= 3 && c.bwEstimate > 0 {
				c.mode = bbrDrain
				c.phaseStart = now
			}
		}
	case bbrDrain:
		if priorInFlight <= c.bdp() {
			c.mode = bbrProbeBW
			c.probeIdx = 0
			c.phaseStart = now
		}
	case bbrProbeBW:
		minRTT := c.rttStats.MinRTT()
		if minRTT <= 0 {
			minRTT = 100 * time.Millisecond
		}
		if now.Sub(c.phaseStart) >= minRTT {
			c.probeIdx++
			c.phaseStart = now
		}
	}
}

// bdp = BW * minRTT in bytes.
func (c *bbrSender) bdp() protocol.ByteCount {
	if c.bwEstimate == 0 {
		return c.cwnd
	}
	minRTT := c.rttStats.MinRTT()
	if minRTT <= 0 {
		minRTT = c.rttStats.SmoothedRTT()
	}
	if minRTT <= 0 {
		minRTT = 100 * time.Millisecond
	}
	bytesPerSec := float64(c.bwEstimate) / float64(bytesPerSecond)
	return protocol.ByteCount(bytesPerSec * minRTT.Seconds())
}

func (c *bbrSender) updateCwnd() {
	target := protocol.ByteCount(float64(c.bdp()) * bbrCwndGain)
	if min := bbrMinCwndPkts * c.maxDatagramSize; target < min {
		target = min
	}
	if max := c.maxDatagramSize * protocol.MaxCongestionWindowPackets; target > max {
		target = max
	}
	// During startup never shrink below what ACKs have proven usable.
	if c.mode == bbrStartup && target < c.cwnd {
		// grow by acked amount approximation: keep cwnd, pacing drives rate
		return
	}
	c.cwnd = target
}

func (c *bbrSender) OnCongestionEvent(packetNumber protocol.PacketNumber) {
	// BBR does not cut the window on loss; the BW model already
	// reflects the bottleneck. Just drop the sent record.
	delete(c.sent, packetNumber)
}

func (c *bbrSender) OnSpuriousLoss(packetNumber protocol.PacketNumber) {}

func (c *bbrSender) SetMaxDatagramSize(size protocol.ByteCount) {
	c.maxDatagramSize = size
	c.pacer.maxDatagramSize = size
}
