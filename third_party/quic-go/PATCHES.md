# HomeGuardian local fork of quic-go v0.66.0 (MIT, see LICENSE)

Trimmed: tests, integrationtests, testdata, example, interop, metrics removed.
Patches:
1. `internal/congestion/bbr_sender.go` — BBRv1-style congestion control
   (delivery-rate max filter, Startup/Drain/ProbeBW gain cycle, pacing).
   Upstream quic-go ships Reno only, which collapses on high-RTT lossy
   WARP MASQUE paths. apernet/quic-go (hysteria fork) was audited first:
   MIT but no BBR sender / SetCongestionControl in v0.65, and older BBR
   forks (daeuniverse, qiulaidongfeng) predate the quic-go v0.66 API that
   connect-ip-go/usque require, so BBR is implemented here instead.
2. `internal/ackhandler/sent_packet_handler.go` — NewRenoSender ->
   NewBBRSender (2 sites).
