# Quality-aware routing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an operator prefer reliable links and routes over faster lossy ones, without discarding the only usable path.

**Architecture:** Score the selected tunnel from existing probe outcomes and publish its metrics alongside legacy minimum latency. Negotiate one scoring profile per weighted routing snapshot, reuse Dijkstra and the latency-first packet bit, and carry actual RTT separately from points. Keep the legacy least-hop table independent.

**Tech Stack:** Rust, Tokio, petgraph, prost/protobuf, generated FlagsPatch, clap, existing in-memory ring tunnels. No new dependencies.

**Spec:** [2026-12-15-quality-aware-routing-design.md](../specs/2026-12-15-quality-aware-routing-design.md) · baseline `e663953d`

## Global Constraints

- `quality_first = false`, `quality_loss_weight = 2` (1–100), `quality_hop_penalty = 5` (0–1,000). Disabled means no change to legacy selection, reporting or probe cadence.
- `edge_score = H + RTT_ms + round_half_up(W × b² / 10,000)` for loss `b` in basis points. Use wide, saturating path sums; points are not milliseconds or hops.
- Use the most recent 100 completed attempts; require at least 20 and a measured RTT for loss. Five consecutive failures still close the connection. No new probe protocol.
- `p2p_only`, relay permissions, avoidance, suppressed edges, liveness tokens, forwarding limits, active flow bindings and explicit least-hop control traffic remain authoritative.
- Only compatible domains use quality weights. On fallback use latency-first for quality-enabled weighted traffic, not hop-first. No new packet bits or GUI controls.
- Paths below use `P = easytier-core/src/peers`, `C = easytier-core/src/config`, `PB = easytier-proto/proto`. Tests live in the named modules unless explicitly separated. Run commands from the workspace root.
- Execute in an isolated branch with one writer at a time. Each task gets a fresh implementer and independent diff review (spec and quality) before the next task. Stage only named changes, not unrelated files. Record red/green evidence and commits in the execution ledger.

## Review Focus

1. A downshift to good direct service must not strand an idle, displaced link at its last bad measurement (Tasks 3, 9).
2. A late report or map response from a previous center must not make an obsolete map usable (Task 5).
3. A suppressed source or dangling adjacency must not veto an otherwise compatible domain (Task 6).
4. An oversized remote RTT must not overflow on 32-bit hosts or override relay avoidance (Tasks 2, 6).
5. A healthy measured link with zero loss and a warming link with unknown loss must remain distinguishable through serialization, digest and CLI (Tasks 4, 8).

---

### Task 1: Configure and validate the opt-in profile

**Files:** `PB/{common,api_manage}.proto`, `easytier-proto/src/common.rs`, `C/{toml,api_input}.rs`, `easytier-core/src/instance/config.rs`, `easytier-core/src/wasi/web_client.rs`, `easytier/src/core.rs`, `easytier/locales/app.yml`.

**Interfaces:** Extend `common.Flags` and generated `FlagsPatch`; add `FlagsPatch::validate_quality(&self) -> anyhow::Result<()>`. Consumers use resolved `Flags`, not raw protobuf zero defaults.

- [ ] **Red:** Add `quality_flags_round_trip` tests for CLI, TOML and `NetworkConfigExt`: `assert_eq!((f.quality_first, f.quality_loss_weight, f.quality_hop_penalty), (false, 2, 5))` when absent; explicit `(true,100,0)` and `Some(false)` survive patch/export/reload. Assert weight 0/101, hop 1,001, negatives and oversized integers fail with the flag name; 1 and 1,000 are valid boundaries.
- [ ] **Verify red:** `cargo test -p easytier-proto -p easytier-core -p easytier --lib quality_flags` must expose missing fields or rejected options, not an unrelated environment error.
- [ ] **Implement:** Add annotated fields 45–47 (bool, uint32, uint32) and optional manage fields 77–79 in the same order. Reuse descriptor-driven CLI generation and localized help. Validate present values in `flags_from`, TOML loading (including `--check-config`) and `gen_config`; revalidate the final merged patch at `CoreInstanceConfig::from_toml_with_host` (test an invalid programmatic override). Map both ways in `set_network_flags` and `gen_config`. Preserve unset versus explicit zero. Copy the three optional fields alongside `latency_first` in the WASI adapter. Test that an unrelated form save preserves the configured profile, including when a legacy form omits it; `Flags::form()` treats API booleans as managed, so preserve an omitted quality toggle explicitly in the merge. Do not edit generated Rust.
- [ ] **Verify green:** Repeat red command and `cargo test -p easytier-core --lib config::`; all new cases execute and pass.
- [ ] **Commit:** `git commit -m 'feat(config): add validated quality-first routing flags'` after staging Task 1 files.

### Task 2: Score links and publish precise probe observations

**Files:** Create `P/quality.rs`; modify `P/mod.rs`, `P/conn/{peer_conn,peer_conn_ping}.rs`, `easytier-core/src/tunnel/stats.rs`.

**Interfaces:** `QualityProfile { weight: u32, hop_penalty: u32 }`, `QualityProfile::from_flags(&Flags) -> Option<Self>`, `score(self, rtt_ms: u32, loss_bps: Option<u32>) -> u64`; `LinkSample { rtt_us: u64, loss_bps: Option<u32> }`; `PeerConn::quality_sample(&self) -> Option<LinkSample>`.

- [ ] **Red:** `quality_score_examples` asserts `assert_eq!(scores, [15,17,47,65,215])` at 10 ms and `[0,100,400,500,1000]` bps, `W=2,b=50` rounds 0.5 up, `W=100,H=0,b=10000` adds 1,000,000 to `i32::MAX` without overflow. `quality_probe_window` asserts no RTT → no sample; 19 attempts → unknown, 1/20 → 500 bps, 1/21 → 476, 1/100 → 100 then zero after eviction. Check reconnect reset, echo success without RTT update and five failures closing.
- [ ] **Verify red:** `cargo test -p easytier-core --lib quality_` fails on missing score/sample behavior.
- [ ] **Implement:** Read the existing `WindowLatency` count and sum on its single recording task. Publish a coherent copy of the selected connection's RTT and optional nearest-basis-point fraction using the existing synchronization primitives, without changing the displayed legacy loss. Use whole ms floored at 1 for nonzero RTT, `(W*b*b + 5000)/10000` in `u64`, and no penalty for absent loss. Keep the current timeout and echo classification.
- [ ] **Verify green:** Repeat red command and `cargo test -p easytier-core --lib peer_conn_ping`; confirm the existing loss, echo and backoff tests still pass.
- [ ] **Commit:** `git commit -m 'feat(peers): derive quadratic scores from completed probe windows'`.

### Task 3: Select a stable default tunnel

**Files:** `P/conn/peer.rs` (including existing binding tests), `P/conn/peer_conn.rs` (test-only sample injection).

**Interfaces:** Consume Task 2. Add `Peer::selected_quality(&self) -> Option<LinkSample>` and a maintenance evaluation shared by the five-second timer and tests. Store pending challenger ID and incumbent ID under the existing selection lock.

- [ ] **Red:** Extend ring-pair fixtures with `quality_connection_hold`: score 100 vs 90 stays incumbent on tick one, flips on tick two; 91, a different challenger or a closed contender resets the streak. Assert stable RTT/UUID ordering at initial election, immediate measured-over-unmeasured and closed-incumbent replacement. `quality_flow_and_sampling` checks a bound active flow stays, a new bucket switches, idle/closed buckets rebind, a single active or displaced lossy link stays fast, and idle healthy links return to adaptive probing.
- [ ] **Verify red:** `cargo test -p easytier-core --lib conn::peer::tests::quality_` exposes missing selection behavior.
- [ ] **Implement:** Preserve the disabled five-second cache clear. In quality mode rank live measured links by `(score, raw RTT, UUID)` before unmeasured startup classes. Compare `10 * challenger <= 9 * incumbent` twice, only on maintenance ticks. Select on demand when idle without advancing the streak on reads. Reuse `fast_ping` for active peers and links with outstanding loss until the window clears; keep flow affinity and avoid holding a map guard across an await.
- [ ] **Verify green:** `cargo test -p easytier-core --lib conn::peer::tests` passes old and new tests.
- [ ] **Commit:** `git commit -m 'feat(peers): stabilize quality-based tunnel selection and recovery'`.

### Task 4: Advertise the selected tunnel without breaking legacy readers

**Files:** `PB/peer_rpc.proto`, `easytier-proto/src/peer_rpc.rs`, `P/conn/peer_map.rs`, `P/peer_center/server.rs`, `P/quality.rs`.

**Interfaces:** Add `RoutingQualityProfile { uint32 version=1, weight=2, hop_penalty=3 }` (version 1), `PeerInfoForGlobalMap.quality_profile` tag 2 and optional `DirectConnectedPeerInfo.{quality_rtt_ms: int32,loss_rate_bps: uint32}` tags 2,3. Keep `direct_peer_info(&[Arc<PeerMap>]) -> PeerInfoForGlobalMap` async for both normal and foreign callers.

- [ ] **Red:** `quality_peer_report` checks that a 10 ms/10% tunnel and selected 25 ms/0% tunnel yield `(latency_ms,quality_rtt_ms,loss_rate_bps) == (10,Some(25),Some(0))`, even before data sends. `quality_digest` asserts `None != Some(0)` on the wire and in digests, and changing only profile, loss or quality RTT invalidates a prior digest. Decode a legacy latency-only payload and check absent extensions.
- [ ] **Verify red:** `cargo test -p easytier-proto -p easytier-core --lib quality_` fails on missing extensions.
- [ ] **Implement:** Map validated profiles to/from version 1. Read the selected sample from the same peer map used for legacy minimum RTT. Disabled reporters omit extensions. Hash presence and values in deterministic peer order without changing expiration; update all exhaustive message literals including the API conversion (no invented quality sample).
- [ ] **Verify green:** Repeat red command and `cargo test -p easytier-core --lib peer_center::server`; removal, replacement and expiry still pass.
- [ ] **Commit:** `git commit -m 'feat(peer-center): advertise selected link metrics and scoring profile'`.

### Task 5: Propagate quality changes and expire stale snapshots

**Files:** Create `P/peer_center/quality_updates.rs`; modify `P/peer_center/{mod,instance}.rs`.

**Interfaces:** `ReportState::should_report(&mut self, center: PeerId, row: &PeerInfoForGlobalMap, now: Instant) -> bool`, `acknowledge(&mut self, center: PeerId, row: PeerInfoForGlobalMap, now: Instant)`. A single read-locked `MapSnapshot` holds map, center, digest, last successful response and generation. Pass time explicitly for deterministic tests.

- [ ] **Red:** `quality_report_timing` checks 100→109 never early, 100→110 twice reports; 10→11 does not, 10→12 twice does. Reversal resets, multiple changes coalesce, failed send retries without advancing, availability/profile changes send promptly, topology/center changes and 60 s refresh still send. `quality_map_freshness` checks unchanged digest extends freshness, no response for 180 s forces digest zero and fallback, successful full response recovers, center replacement rejects obsolete responses. Assert at most 10 s detection + 15 s fetch in a healthy simulated schedule.
- [ ] **Verify red:** `cargo test -p easytier-core --lib peer_center::` fails on timing or missing state.
- [ ] **Implement:** Compare against last acknowledged row every 5 s; keep streaks by neighbor and sign, clear on ack. Preserve existing error retries and disabled cadence. Keep the 15 s normal fetch. Separate freshness from content generation; old-center data cannot become fresh by digest coincidence. Capture generation at `begin_update`; acknowledge only that generation at `end_update`. `need_update` must see stale transitions without waiting for a successful fetch and avoid rebuilding on each unchanged digest.
- [ ] **Verify green:** Repeat red command; include a newer map arriving during a rebuild and assert another update remains pending.
- [ ] **Commit:** `git commit -m 'feat(peer-center): coalesce link changes and track map freshness'`.

### Task 6: Build the compatible quality-weighted route table

**Files:** Create `P/route/quality.rs`; modify `P/route/{mod,graph_algo,peer_ospf_route}.rs`, `P/peer_center/{instance,mod}.rs`, `P/quality.rs`.

**Interfaces:** Extend `RouteCostCalculatorInterface` with a default-disabled `quality_snapshot(&self) -> Option<&MapSnapshot>` using the frozen Task 5 state. Expose `MapSnapshot` within the peer domain, not the public API. Pass resolved local profile into weighted rebuilds. `QualityMode` distinguishes disabled, active, missing map, stale map, missing/unsupported/mismatched profile with blocking peer. Extend `OspfNextHopInfo` with optional score (`u64`), estimated-RTT flag and mode, retaining `path_len` and `path_latency` units.

- [ ] **Red:** `quality_triangle` asserts at 10% loss `(next, hops, RTT, score) == (B,2,40,Some(50))`, at 4% direct score 47, and when alone direct score 215. `quality_domain` covers no map, stale, stripped or mismatched profiles, recovery, local mismatch, leaf, suppressed and dangling rows. `quality_direction` covers unknown forward loss, absent forward edge, invalid loss/RTT and missing RTT (505). `quality_order` checks deterministic ties under reversed insertion order, positive decreasing suffix costs, and an avoided relay versus accumulated cost above `i32::MAX`.
- [ ] **Verify red:** `cargo test -p easytier-core --lib route::` fails on missing weighted behavior.
- [ ] **Implement:** Collect source IDs from actual eligible OSPF edges plus local, not raw center keys. Check all profiles once per snapshot; choose the lowest blocking ID deterministically. Keep legacy least-hop and fallback latency calculations. Use the complete reverse observation only when the forward entry is absent. With valid RTT and absent loss use RTT + H. Treat out-of-range observations as unavailable; use 500 ms + H when no usable observation exists. Never add topology from the center.
- [ ] **Implement:** Reuse `dijkstra_with_first_hop` with a quality-specific cost ordered by `(avoid_count, total_points, hops, first_hop_id)` using saturating sums and preserving the first nonempty hop. Carry RTT and estimate status along the winning path without using them as score or tie-breaks. Clamp only on export to legacy `i32`. Keep the legacy graph behavior separate; never encode ordinary points into the avoidance sentinel.
- [ ] **Verify green:** Repeat red command and `cargo test -p easytier-core --lib peer_center::`; verify both tables from one snapshot and stale fallback without topology change.
- [ ] **Commit:** `git commit -m 'feat(route): compute domain-compatible quality paths separately from RTT'`.

### Task 7: Apply weighted forwarding consistently

**Files:** `P/{context,peer_manager,relay_peer_map}.rs`, `P/conn/peer_map.rs`, `P/foreign_network/mod.rs`, `easytier-core/src/gateway/proxy/service.rs`, `easytier-proto/src/common.rs`.

**Interfaces:** `Flags::weighted_forwarding(&self) -> bool` returns `(quality_first || latency_first) && !p2p_only`. Existing `NextHopPolicy::LeastCost` and `PeerManagerHeader::is_latency_first()` remain the wire contract.

- [ ] **Red:** `quality_forwarding_policy` covers all eight flag combinations, restore legacy behavior on disable, and both proxy snapshot and wrapped KCP/QUIC route checks. `quality_relay_handshake` asserts request and ACK use `LeastCost`, liveness tokens remain intact, explicit control packets stay least-hop, and existing forward-counter downgrade/drop still applies.
- [ ] **Verify red:** `cargo test -p easytier-core --lib quality_` exposes lost weighted requests.
- [ ] **Implement:** Apply the helper at packet policy and gateway snapshot creation and wrapped proxy permission checks. Preserve the three configured values in peer snapshots and appropriate foreign defaults. Verify `send_msg_internal` consults weighted gateway before direct delivery and retains permitted direct fallback. Reuse existing relay handshake policy plumbing; do not reinterpret relay-local flags as an instruction to rewrite transit packets.
- [ ] **Verify green:** Repeat red command and `cargo test -p easytier-core --lib relay_peer_map`; verify legacy policies, proxy tests and restricted relay behavior.
- [ ] **Commit:** `git commit -m 'feat(peers): request weighted forwarding for quality-first traffic'`.

### Task 8: Explain decisions through management and CLI

**Files:** `PB/{common,core_peer,api_instance}.proto`, `easytier-proto/src/{api,peer_rpc}.rs`, `P/route/peer_ospf_route.rs`, `easytier/src/easytier-cli.rs`, `easytier/locales/app.yml`.

**Interfaces:** Add optional `common.RouteQuality` at tag 18 on both `Route` messages with `policy`, `fallback_reason`, optional `blocking_peer_id`, optional `score`, `estimated_rtt` (tags 1–5). Use existing weighted next-hop, hop and RTT fields. Peer-center rows use Task 4 fields.

- [ ] **Red:** `quality_route_diagnostics` checks core→API→JSON preserves `score=50`, `cost_latency_first=2`, `path_latency_latency_first=40`, selected next hop B and mismatch peer ID. `quality_cli` checks points are not `ms`, unknown probe loss is not `0%`, measured zero is, estimated RTT is marked, and old payloads still render.
- [ ] **Verify red:** `cargo test -p easytier-proto -p easytier-core --lib quality_` and `cargo test -p easytier --bin easytier-cli quality_` expose missing fields or display behavior.
- [ ] **Implement:** Map weighted decision metadata in `list_routes` and conversion paths, preserving legacy literals. Extend `route list` and `peer-center` diagnostics (including structured output) with effective policy, fallback, score, selected link RTT and **probe loss**. Preserve legacy output when no quality information exists; keep the old minimum RTT distinguishable from the selected sample.
- [ ] **Verify green:** Repeat both red commands and the unfiltered CLI binary tests; check rendered 40 ms / 50 points versus direct 10 ms / 10% example.
- [ ] **Commit:** `git commit -m 'feat(cli): explain routing quality, probe loss and fallback'`.

### Task 9: Prove delivery, recovery and rollout across real peers

**Files:** Create `P/peer_manager/quality_tests.rs`; register under `#[cfg(test)]` in `P/peer_manager.rs`; use `P/peer_center/{instance,server}.rs` and `P/relay_peer_map.rs` test seams only where needed.

**Interfaces:** Reuse `check_nic_filter_destination_routing`'s portable managers, `create_ring_tunnel_pair`, host packet receivers, secure relay test transport, and real report/fetch handlers. Inject observations at the measurement or report boundary only; do not stub the chosen next hop.

- [ ] **Red/control:** `quality_delivery_triangle` sends unique payloads over A–C and A–B–C. Require observed transit at B, secure handshake and delivery at C under 10% loss, then no transit at B on recovery or relay loss. `quality_delivery_diamond` changes only B→D loss in A–B–D/A–C–D, requires digest change, fetch and forwarding via C with unchanged RTT/topology. Prove the tests discriminate by running first with quality disabled, expecting the relay assertions to fail; retain disabled runs as explicit direct-path controls.
- [ ] **Verify red control:** `cargo test -p easytier-core --lib quality_delivery -- --nocapture` must show the expected path difference rather than a connection timeout.
- [ ] **Integrate:** Enable matching profiles; add mixed-version fallback, profile restoration, stale recovery, single remaining route, avoided/suppressed relay and `p2p_only` checks. Bound readiness waits by observable state; inject time for reporting, not wall-clock sleeps. Stop all managers. Fix any exposed wiring defects with a focused regression before rerunning.
- [ ] **Verify green:** Repeat delivery tests and compare delivered packets, route transitions, probe counts and convergence against latency-first. Run `cargo fmt --all -- --check`, `cargo test -p easytier-proto -p easytier-core --lib`, `cargo test -p easytier --lib quality_`, `cargo test -p easytier --bin easytier-cli`, `cargo check -p easytier-core --no-default-features` and `git diff --check`. Record actual results and any environmental exclusions; no default changes.
- [ ] **Commit:** `git commit -m 'test(peers): verify quality routing over live in-memory meshes'`. Obtain an independent whole-branch review and rerun affected checks after fixes. Do not merge or push without authorization.
