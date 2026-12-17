# Quality Routing: TCP Retransmit Loss, Tail Latency, and Recovery Probation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make quality-first routing count TCP retransmission loss, score p95 tail latency instead of the average, and hold recently stalled tunnels out until they recover.

**Architecture:** Keep the existing edge-score formula and additive path cost. Replace the scored RTT input with a 32-sample nearest-rank p95 and combine probe loss with Linux `TCP_INFO` retransmission loss via `max`. Add a recovery map to `Peer`'s existing quality selection state so stalled/displaced connections must complete clean maintenance ticks before challenging again. Bump the wire quality profile version to 2 so mixed-version peers fall back instead of mixing semantics. Adopt upstream `6487a5e4` (skip unmeasured connections when reporting legacy latency).

**Tech Stack:** Rust, tokio, `nix::libc` on Linux (already a dependency), existing `WindowLatency` atomic ring, existing peer-center quality report protocol.

**Spec:** Chat-approved design plus this plan. Upstream audit: upstream has no quality routing, `TCP_INFO`, or p95 scoring; adopt only its unmeasured-latency reporting fix (`6487a5e4`).

> **Follow-up fixes (current implementation):** Kept profile version at 1 for partial rollout; scored RTT is now the slowest-decile mean over 100 pongs; reliable transports start recovery probation directly on a probe timeout or >=500 ms probe; TCP/WS/WSS/QUIC share existing sockets for stats (no dup fd); transport loss converts one-way resend ratio to round-trip loss; recovering links can win when the incumbent is recovering or far worse; stalled active flows rebind; path_latency display uses the reported average RTT while scoring uses the tail RTT.

## Global Constraints

- Defaults, flags, CLI flags and score formula stay unchanged: `score = hop_penalty + rtt_ms + round_half_up(weight * loss_bps² / 10000)`.
- Non-Linux / non-raw-TCP transports keep probe-loss behavior (`loss` from probes only); TCP stats unavailable must degrade to unknown, never zero.
- Probe-loss warm-up stays at 20 attempts; transport loss has its own minimum of 20 sent segments and is unknown until then.
- Tail window is 100 successful `Pong` samples; scored RTT is the mean of the slowest 10% (10 samples).
- Recovery probation starts directly on a reliable-transport probe timeout or `>=500 ms` probe; spiked connections need 6 clean maintenance ticks before challenging.
- Never strand traffic: closure fallback and only-live-connection selection ignore probation.
- Quality routing disabled keeps existing legacy behavior and adds no probes/reports.
- Upstream-adopted change: unmeasured connections (`latency_us == 0`) are skipped in `direct_peer_info`; a peer with none measured is omitted until its first sample.

## Review Focus

- TCP_INFO short/shortened structs on old kernels must report unknown, not zero.
- Counter wrap/reset and zero-segment intervals must not manufacture 100% loss.
- Recovery probation must not block traffic when the incumbent closes or is the only link.
- p95 window must not let one slow sample linger forever on idle adaptive probing.
- Profile version bump must make v1 reports fall back, not validate as current.

---

### Task 1: p95 latency window and sample model

**Files:**
- Modify: `easytier-core/src/tunnel/stats.rs`
- Modify: `easytier-core/src/peers/quality.rs`
- Test: unit tests in both files

**Interfaces:**
- `WindowLatency::percentile_latency_us(&self, percentile: u8) -> Option<u32>`
- `QUALITY_RTT_WINDOW_SIZE: u32 = 32`
- `LinkSample { rtt_us: u64, avg_rtt_us: u64, loss_bps: Option<u32> }`
- `LinkSample::from_measurements(p95_rtt_us: Option<u32>, avg_rtt_us: u32, attempts: (u32, u32), transport_loss_bps: Option<u32>) -> Option<Self>`
- `LinkSample::has_tail_spike(&self) -> bool`
- `TransportLossWindow` (`record`, `loss_bps`) in `quality.rs`
- `ROUTING_QUALITY_PROFILE_VERSION = 2`

- [ ] Add failing tests for p95 rank/rollover, tail spike threshold, max(probe, transport) loss, transport window min segments/rounding/cap/rollover, profile v2 acceptance and v1 rejection.
- [ ] Run `cargo test -p easytier-core --lib peers::quality` and see failures.
- [ ] Implement stats + quality model changes.
- [ ] Run tests green; then `cargo test -p easytier-core --lib tunnel::stats`.
- [ ] Commit.

### Task 2: TCP_INFO transport stats plumbing and pinger integration

**Files:**
- Modify: `easytier-core/src/socket/tcp.rs`
- Modify: `easytier-core/src/tunnel/mod.rs`
- Modify: `easytier-core/src/tunnel/tcp.rs`
- Modify: `easytier/src/socket/tcp.rs`
- Modify: `easytier-core/src/peers/conn/peer_conn.rs`
- Modify: `easytier-core/src/peers/conn/peer_conn_ping.rs`
- Test: unit tests in `peer_conn_ping.rs` and Linux `easytier/src/socket/tcp.rs`

**Interfaces:**
- `TcpRetransmitCounters { retransmitted_segments: u32, sent_segments: u32 }`
- `TcpRetransmitStats::counters(&self) -> Option<TcpRetransmitCounters>`
- `VirtualTcpSocket::tcp_retransmit_stats(&self) -> Option<Arc<dyn TcpRetransmitStats>>`
- `Tunnel::tcp_retransmit_stats(&self) -> Option<Arc<dyn TcpRetransmitStats>>`
- `PeerConnPinger::new(..., rtt_tail_stats: Arc<WindowLatency>, ...)`
- `PeerConnPinger::with_tcp_retransmit_stats(mut self, stats: Option<Arc<dyn TcpRetransmitStats>>) -> Self`

- [ ] Add failing pinger test: fake counters with baseline then 1 retrans / 10 segments yields `loss_bps == Some(1000)` in sample; probe loss 2000 dominates transport 1000; missing/Runtime non-Linux returns probe-only.
- [ ] Add Linux socket test that `RuntimeTcpSocket::new` exposes a stats handle that still reads after `into_split`.
- [ ] Implement trait/handle + Linux `TCP_INFO` read using duplicated fd (`F_DUPFD_CLOEXEC`), checking `optlen` covers fields and falling back `data_segs_out` -> `segs_out` -> unknown.
- [ ] Wire handle through `TcpTunnel`/`Tunnel`/`PeerConn` into pinger with a delta window tracker.
- [ ] Run targeted tests (`cargo test -p easytier-core --lib peers::conn::peer_conn_ping`, `cargo test -p easytier --lib socket::tcp`) and commit.

### Task 3: Selection scoring uses p95 + recovery probation

**Files:**
- Modify: `easytier-core/src/peers/conn/peer.rs`
- Modify: `easytier-core/src/peers/conn/peer_conn.rs` (test helpers)
- Test: `peer.rs` quality tests

**Interfaces:**
- `QualitySelectionState` gains `recovering: BTreeMap<PeerConnId, u32>`
- `RECOVERY_HEALTHY_TICKS: u32 = 6`
- `LinkSample` literals/tests updated with `avg_rtt_us`; test helper `record_quality_sample_with_avg_for_test`

- [ ] Add failing tests: tail-spike sample marks connection recovering; displaced incumbent stays out until 6 clean ticks then existing 2-tick 10% hold; closure/bare-link fallback still selects recovering conn; fast-ping stays on for tail spike/recovering.
- [ ] Implement recovery map update in `run_maintenance_tick`, filtering in ranking/selection, cleanup on close/profile off, and fast-ping trigger.
- [ ] Update existing selection tests for new p95 sample shape and probation expectations.
- [ ] Run `cargo test -p easytier-core --lib peers::conn::peer` and commit.

### Task 4: Reporting/version/CLI and upstream unmeasured fix

**Files:**
- Modify: `easytier-core/src/peers/conn/peer_map.rs`
- Modify: `easytier-core/src/peers/peer_center/quality_updates.rs`
- Modify: `easytier-core/src/peers/route/quality.rs`
- Modify: `easytier-core/src/peers/route/peer_ospf_route.rs` (test profile fixtures)
- Modify: `easytier/src/easytier-cli.rs`
- Test: related unit/mesh tests

- [ ] Adopt upstream `min_measured_latency_us` skip-zero fix + its tests in `peer_map.rs`.
- [ ] Update quality profile fixture versions to current (2), unsupported fixtures to another version; update CLI loss label from probe-only to combined loss and its tests.
- [ ] Update docs/tests for selected RTT = scored p95.
- [ ] Run targeted tests and full core/CLI test suites where practical; commit.

### Task 5: Final verification

- [ ] Run `cargo test -p easytier-core --lib` and `cargo test -p easytier --lib` plus formatting (`cargo fmt --check`) if available.
- [ ] Review diff for stale comments/docs and verify upstream audit findings mentioned in final report.
- [ ] Commit any final fixes; report branch, commits, test evidence, and adopted/not-adopted upstream findings.
