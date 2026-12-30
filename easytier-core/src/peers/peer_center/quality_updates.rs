use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use crate::{
    config::PeerId,
    peers::quality::QualityProfile,
    proto::peer_rpc::{DirectConnectedPeerInfo, GetGlobalPeerMapResponse, PeerInfoForGlobalMap},
};

use super::Digest;

/// Interval between quality-change evaluations against the last
/// acknowledged report.
pub const REPORT_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Periodic full-report refresh, also the legacy cadence when quality
/// routing is disabled.
pub const REPORT_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// Normal global-map fetch interval.
pub const MAP_FETCH_INTERVAL: Duration = Duration::from_secs(15);
/// A map with no successful response for this long is stale: its digest
/// is forced to zero and quality routing falls back.
pub const MAP_STALE_AFTER: Duration = Duration::from_secs(180);
/// Legacy periodic full sync: once the last *full* map response is
/// more than this old (`as_secs() > 120`), the next fetch request
/// again sends digest zero. Separate from freshness: unchanged-digest
/// successes extend freshness without moving this deadline.
pub const MAP_FULL_REFRESH_AFTER: Duration = Duration::from_secs(120);

/// Reporting state for one peer-center client job.
///
/// Quality changes are compared against the last *acknowledged* row:
/// an edge-score change of at least `max(2 points, 10% of the last
/// reported score)`, with the hop penalty capped by
/// [`QualityProfile::for_link_comparison`], sustained for two consecutive
/// checks in the same direction prompts a report, coalescing every
/// changed edge into the single row sent. Profile and measurement-availability changes,
/// topology changes, center changes and the 60 s refresh prompt
/// immediately. With quality disabled (no profile and no quality
/// fields) only the legacy triggers apply.
#[derive(Clone, Debug, Default)]
pub struct ReportState {
    ack_center: Option<PeerId>,
    ack_row: Option<PeerInfoForGlobalMap>,
    ack_time: Option<Instant>,
    last_eval: Option<Instant>,
    streaks: BTreeMap<PeerId, (i8, u32)>,
}

impl ReportState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn should_report(
        &mut self,
        center: PeerId,
        row: &PeerInfoForGlobalMap,
        now: Instant,
    ) -> bool {
        let Some(ack_row) = &self.ack_row else {
            return true;
        };
        if self.ack_center != Some(center) {
            return true;
        }
        if let Some(ack_time) = self.ack_time
            && now.saturating_duration_since(ack_time) >= REPORT_REFRESH_INTERVAL
        {
            return true;
        }
        let topology_changed = ack_row.direct_peers.len() != row.direct_peers.len()
            || ack_row.direct_peers.keys().ne(row.direct_peers.keys());
        if topology_changed || ack_row.quality_profile != row.quality_profile {
            return true;
        }
        // Measurement availability (RTT or loss presence) prompts
        // immediately for neighbors present in both rows; added or
        // removed neighbors are topology changes handled above.
        let availability_changed = row.direct_peers.iter().any(|(peer, info)| {
            ack_row.direct_peers.get(peer).is_some_and(|ack_info| {
                ack_info.quality_rtt_ms.is_some() != info.quality_rtt_ms.is_some()
                    || ack_info.quality_avg_rtt_ms.is_some() != info.quality_avg_rtt_ms.is_some()
                    || ack_info.loss_rate_bps.is_some() != info.loss_rate_bps.is_some()
            })
        });
        if availability_changed {
            return true;
        }

        // Score streaks are evaluated at most once per check interval;
        // prompt triggers above bypass the gate so retries never wait.
        if let Some(last_eval) = self.last_eval
            && now.saturating_duration_since(last_eval) < REPORT_CHECK_INTERVAL
        {
            return false;
        }
        self.last_eval = Some(now);

        let Some(profile) = row
            .quality_profile
            .as_ref()
            .and_then(QualityProfile::from_wire_profile)
            .map(QualityProfile::for_link_comparison)
        else {
            // Quality disabled or unvalidated profile: no score-based
            // early reports, preserving the legacy cadence above.
            self.streaks.clear();
            return false;
        };

        for (peer, info) in &row.direct_peers {
            let Some(ack_info) = ack_row.direct_peers.get(peer) else {
                continue;
            };
            let qualifies = match (edge_score(profile, ack_info), edge_score(profile, info)) {
                (Some(ack_score), Some(score)) => {
                    let sign = match score.cmp(&ack_score) {
                        std::cmp::Ordering::Greater => 1,
                        std::cmp::Ordering::Less => -1,
                        std::cmp::Ordering::Equal => 0,
                    };
                    let delta = score.abs_diff(ack_score);
                    (sign != 0 && delta >= 2 && delta.saturating_mul(10) >= ack_score)
                        .then_some(sign)
                }
                _ => None,
            };
            match qualifies {
                Some(sign) => {
                    let streak = self.streaks.entry(*peer).or_insert((sign, 0));
                    if streak.0 != sign {
                        *streak = (sign, 1);
                    } else {
                        streak.1 += 1;
                    }
                }
                None => {
                    self.streaks.remove(peer);
                }
            }
        }
        self.streaks.values().any(|&(_, count)| count >= 2)
    }

    pub fn acknowledge(&mut self, center: PeerId, row: PeerInfoForGlobalMap, now: Instant) {
        self.ack_center = Some(center);
        self.ack_row = Some(row);
        self.ack_time = Some(now);
        self.last_eval = Some(now);
        self.streaks.clear();
    }
}

/// One coherent global-map snapshot: the last full map received from a
/// center, the center it came from, its digest, the time of the last
/// successful response from that center, and a content generation.
///
/// Freshness (`last_success`) is separate from content generation:
/// unchanged-digest successes extend freshness without bumping the
/// generation, while entering stale, recovering from stale (even with
/// an identical map) and replacing the center each bump it exactly
/// once. The time of the last full response (`last_full`) separately
/// drives the legacy periodic full-fetch request digest and is moved
/// only by accepted full responses. Time is passed explicitly so
/// tests are deterministic; the production caller passes
/// `Instant::now()`.
#[derive(Clone, Debug)]
pub struct MapSnapshot {
    map: BTreeMap<PeerId, PeerInfoForGlobalMap>,
    center: PeerId,
    digest: Digest,
    last_success: Option<Instant>,
    last_full: Option<Instant>,
    generation: u64,
    stale: bool,
}

impl Default for MapSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl MapSnapshot {
    pub fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            center: PeerId::default(),
            digest: Digest::default(),
            last_success: None,
            last_full: None,
            generation: 0,
            stale: true,
        }
    }

    pub fn map(&self) -> &BTreeMap<PeerId, PeerInfoForGlobalMap> {
        &self.map
    }

    pub fn center(&self) -> PeerId {
        self.center
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn last_success(&self) -> Option<Instant> {
        self.last_success
    }

    pub fn last_full(&self) -> Option<Instant> {
        self.last_full
    }

    fn clock_expired(&self, now: Instant) -> bool {
        self.last_success
            .is_none_or(|t| now.saturating_duration_since(t) >= MAP_STALE_AFTER)
    }

    pub fn is_stale_at(&self, now: Instant) -> bool {
        self.stale || self.clock_expired(now)
    }

    pub fn is_fresh_at(&self, now: Instant) -> bool {
        !self.is_stale_at(now)
    }

    pub fn effective_digest_at(&self, now: Instant) -> Digest {
        if self.is_stale_at(now) {
            Digest::default()
        } else {
            self.digest
        }
    }

    /// Digest sent with the next fetch request: zero when stale, or
    /// when the last full response is more than
    /// [`MAP_FULL_REFRESH_AFTER`] old (`as_secs() > 120`, the legacy
    /// periodic-full-sync reset). Unlike [`Self::effective_digest_at`]
    /// this never changes the stored/public digest or generation.
    pub fn request_digest_at(&self, now: Instant) -> Digest {
        if self.is_stale_at(now) {
            return Digest::default();
        }
        match self.last_full {
            Some(last_full)
                if now.saturating_duration_since(last_full).as_secs()
                    <= MAP_FULL_REFRESH_AFTER.as_secs() =>
            {
                self.digest
            }
            _ => Digest::default(),
        }
    }

    pub fn generation_at(&self, now: Instant) -> u64 {
        if self.stale || !self.clock_expired(now) {
            self.generation
        } else {
            // Clock expiry is a pending generation until materialized
            // by expire_at; recovery skips this virtual value.
            self.generation.wrapping_add(1)
        }
    }

    pub fn expire_at(&mut self, now: Instant) -> bool {
        if self.stale || !self.clock_expired(now) {
            return false;
        }
        self.stale = true;
        self.digest = Digest::default();
        self.generation = self.generation.wrapping_add(1);
        true
    }

    pub fn observe_center(&mut self, center: PeerId, now: Instant) -> bool {
        if center == self.center {
            return false;
        }
        if !self.stale && self.clock_expired(now) {
            // Skip the pending clock-expiry generation so it cannot
            // collide with a generation acknowledged from it.
            self.generation = self.generation.wrapping_add(1);
        }
        self.center = center;
        self.digest = Digest::default();
        self.last_full = None;
        self.stale = true;
        self.generation = self.generation.wrapping_add(1);
        true
    }

    pub fn apply_response(
        &mut self,
        center: PeerId,
        resp: &GetGlobalPeerMapResponse,
        now: Instant,
    ) -> bool {
        if center != self.center {
            // A late response from a previous center must not make
            // the old map fresh, even on a digest coincidence.
            return false;
        }
        let unchanged = resp.digest.is_none() && resp.global_peer_map.is_empty();
        if unchanged {
            if self.stale {
                return false;
            }
            if self.clock_expired(now) {
                // Leaving (unmaterialized) stale is a generation
                // transition even though the content is unchanged.
                self.generation = self.generation.wrapping_add(2);
            }
            self.last_success = Some(now);
            return true;
        }
        let was_stale = self.is_stale_at(now);
        let changed = was_stale
            || resp.digest.unwrap_or_default() != self.digest
            || resp.global_peer_map != self.map;
        if changed {
            self.generation = self.generation.wrapping_add(1);
            if was_stale && !self.stale {
                // Skip the virtual clock-expiry generation.
                self.generation = self.generation.wrapping_add(1);
            }
        }
        self.map = resp.global_peer_map.clone();
        self.digest = resp.digest.unwrap_or_default();
        self.last_success = Some(now);
        self.last_full = Some(now);
        self.stale = false;
        true
    }
}

fn edge_score(profile: QualityProfile, info: &DirectConnectedPeerInfo) -> Option<u64> {
    let rtt_ms = u32::try_from(info.quality_rtt_ms?)
        .ok()
        .filter(|rtt| *rtt > 0)?;
    let loss = info.loss_rate_bps.filter(|loss| *loss <= 10_000);
    if info.loss_rate_bps.is_some() && loss.is_none() {
        return None;
    }
    Some(profile.score(rtt_ms, loss))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::peer_rpc::RoutingQualityProfile;

    fn profile(weight: u32, hop_penalty: u32) -> RoutingQualityProfile {
        RoutingQualityProfile {
            version: crate::peers::quality::ROUTING_QUALITY_PROFILE_VERSION,
            weight,
            hop_penalty,
        }
    }

    fn row(
        profile: Option<RoutingQualityProfile>,
        entries: &[(PeerId, i32, Option<i32>, Option<u32>)],
    ) -> PeerInfoForGlobalMap {
        PeerInfoForGlobalMap {
            direct_peers: entries
                .iter()
                .map(|&(peer, latency, rtt, loss)| {
                    (
                        peer,
                        DirectConnectedPeerInfo {
                            latency_ms: latency,
                            quality_rtt_ms: rtt,
                            quality_avg_rtt_ms: None,
                            loss_rate_bps: loss,
                        },
                    )
                })
                .collect(),
            quality_profile: profile,
        }
    }

    fn quality_row(entries: &[(PeerId, i32, Option<u32>)]) -> PeerInfoForGlobalMap {
        // Hop penalty 0 and unknown loss make the edge score equal the RTT.
        row(
            Some(profile(2, 0)),
            &entries
                .iter()
                .map(|&(peer, rtt, loss)| (peer, rtt, Some(rtt), loss))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn quality_report_timing() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);

        // 100 -> 109 never reports early; a smaller change is carried
        // only by the 60 s refresh.
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        for secs in [5, 10, 15, 30, 59] {
            assert!(
                !state.should_report(7, &quality_row(&[(100, 109, None)]), at(secs)),
                "109 at +{secs}s reported early"
            );
        }
        assert!(state.should_report(7, &quality_row(&[(100, 109, None)]), at(60)));

        // 100 -> 110 twice reports: change after the t0 check is
        // detected within 10 s, plus the 15 s fetch = 25 s total.
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(!state.should_report(7, &quality_row(&[(100, 110, None)]), at(5)));
        assert!(state.should_report(7, &quality_row(&[(100, 110, None)]), at(10)));
        assert_eq!(
            REPORT_CHECK_INTERVAL * 2 + MAP_FETCH_INTERVAL,
            Duration::from_secs(25)
        );

        // 10 -> 11 does not (below the 2-point floor); 10 -> 12 twice does.
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 10, None)]), t0);
        assert!(!state.should_report(7, &quality_row(&[(100, 11, None)]), at(5)));
        assert!(!state.should_report(7, &quality_row(&[(100, 11, None)]), at(10)));

        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 10, None)]), t0);
        assert!(!state.should_report(7, &quality_row(&[(100, 12, None)]), at(5)));
        assert!(state.should_report(7, &quality_row(&[(100, 12, None)]), at(10)));

        // Reversal resets the streak: returning to the baseline, and
        // qualifying in the opposite direction, both restart it.
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(!state.should_report(7, &quality_row(&[(100, 110, None)]), at(5)));
        assert!(!state.should_report(7, &quality_row(&[(100, 100, None)]), at(10)));
        assert!(!state.should_report(7, &quality_row(&[(100, 110, None)]), at(15)));
        assert!(state.should_report(7, &quality_row(&[(100, 110, None)]), at(20)));

        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(!state.should_report(7, &quality_row(&[(100, 110, None)]), at(5)));
        assert!(!state.should_report(7, &quality_row(&[(100, 90, None)]), at(10)));
        assert!(state.should_report(7, &quality_row(&[(100, 90, None)]), at(15)));

        // Multiple changed edges coalesce into one report: the row
        // acknowledged at the second check covers the edge that only
        // changed at that check.
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None), (101, 100, None)]), t0);
        assert!(!state.should_report(
            7,
            &quality_row(&[(100, 110, None), (101, 100, None)]),
            at(5)
        ));
        let coalesced = quality_row(&[(100, 110, None), (101, 130, None)]);
        assert!(state.should_report(7, &coalesced, at(10)));
        state.acknowledge(7, coalesced.clone(), at(10));
        assert!(!state.should_report(7, &coalesced, at(15)));

        // A failed send does not advance the baseline: without
        // acknowledge the next check reports again, and only the
        // acknowledgment makes the row the new baseline.
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(!state.should_report(7, &quality_row(&[(100, 110, None)]), at(5)));
        assert!(state.should_report(7, &quality_row(&[(100, 110, None)]), at(10)));
        assert!(state.should_report(7, &quality_row(&[(100, 110, None)]), at(15)));
        state.acknowledge(7, quality_row(&[(100, 110, None)]), at(15));
        assert!(!state.should_report(7, &quality_row(&[(100, 110, None)]), at(20)));

        // Availability and profile changes send promptly (no 5 s wait).
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, Some(0))]), t0);
        assert!(state.should_report(7, &quality_row(&[(100, 100, None)]), at(1)));

        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(state.should_report(
            7,
            &row(Some(profile(2, 0)), &[(100, 100, None, None)]),
            at(1)
        ));

        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(state.should_report(
            7,
            &row(Some(profile(3, 0)), &[(100, 100, Some(100), None)]),
            at(1)
        ));

        // Topology and center changes prompt; the pre-ack state always does.
        let mut state = ReportState::new();
        assert!(state.should_report(7, &quality_row(&[(100, 100, None)]), t0));
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(state.should_report(7, &quality_row(&[(100, 100, None), (101, 50, None)]), at(1)));
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None), (101, 50, None)]), t0);
        assert!(state.should_report(7, &quality_row(&[(100, 100, None)]), at(1)));
        let mut state = ReportState::new();
        state.acknowledge(7, quality_row(&[(100, 100, None)]), t0);
        assert!(state.should_report(9, &quality_row(&[(100, 100, None)]), at(1)));

        // Quality disabled preserves the legacy cadence: latency-only
        // changes wait for topology/center changes or the 60 s refresh.
        let disabled = |latency: i32| row(None, &[(100, latency, None, None)]);
        let mut state = ReportState::new();
        state.acknowledge(7, disabled(10), t0);
        assert!(!state.should_report(7, &disabled(1000), at(5)));
        assert!(!state.should_report(7, &disabled(1000), at(10)));
        assert!(!state.should_report(7, &disabled(1000), at(59)));
        assert!(state.should_report(7, &disabled(1000), at(60)));
    }

    #[test]
    fn quality_high_hop_penalty_still_reports_early() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let link =
            |rtt: i32, loss: u32| row(Some(profile(2, 1000)), &[(100, rtt, Some(rtt), Some(loss))]);
        for degraded in [link(100, 0), link(10, 700)] {
            let mut state = ReportState::new();
            state.acknowledge(7, link(10, 0), t0);
            assert!(!state.should_report(7, &degraded, at(5)));
            assert!(state.should_report(7, &degraded, at(10)));
        }
    }

    fn full_response(entries: &[(PeerId, i32)], digest: Digest) -> GetGlobalPeerMapResponse {
        GetGlobalPeerMapResponse {
            global_peer_map: entries
                .iter()
                .map(|&(peer, rtt)| (peer, quality_row(&[(100, rtt, None)])))
                .collect(),
            digest: Some(digest),
        }
    }

    #[test]
    fn quality_map_freshness() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let unchanged = GetGlobalPeerMapResponse::default();

        // A successful full response makes the snapshot fresh.
        let mut snap = MapSnapshot::new();
        assert!(snap.is_stale_at(t0));
        assert!(snap.observe_center(7, t0));
        assert!(!snap.observe_center(7, t0));
        assert!(snap.apply_response(7, &full_response(&[(99, 25)], 42), t0));
        let generation0 = snap.generation();
        assert_eq!(snap.center(), 7);
        assert_eq!(snap.effective_digest_at(at(179)), 42);
        assert!(snap.is_fresh_at(at(179)));

        // An unchanged-digest success extends freshness without
        // bumping the content generation (no rebuild per fetch).
        assert!(snap.apply_response(7, &unchanged, at(100)));
        assert_eq!(snap.generation(), generation0);
        assert_eq!(snap.last_success(), Some(at(100)));
        assert!(snap.is_fresh_at(at(279)));

        // 180 s without a successful response forces digest zero.
        assert_eq!(snap.effective_digest_at(at(280)), 0);
        assert!(snap.is_stale_at(at(280)));
        assert!(snap.expire_at(at(280)));
        assert!(!snap.expire_at(at(281)));
        assert_eq!(snap.generation(), generation0 + 1);
        assert_eq!(snap.digest(), 0);

        // A successful full response recovers even when the map and
        // digest are identical to the pre-stale ones, and leaving
        // stale is a new generation.
        assert!(snap.apply_response(7, &full_response(&[(99, 25)], 42), at(300)));
        assert!(snap.is_fresh_at(at(300)));
        assert_eq!(snap.effective_digest_at(at(300)), 42);
        assert_eq!(snap.generation(), generation0 + 2);

        // Center replacement rejects obsolete-center responses: they
        // cannot extend freshness by digest coincidence, and the old
        // map does not stay usable for the new center.
        let mut snap = MapSnapshot::new();
        assert!(snap.observe_center(7, t0));
        assert!(snap.apply_response(7, &full_response(&[(99, 25)], 42), t0));
        assert!(snap.observe_center(9, at(10)));
        assert!(snap.is_stale_at(at(10)));
        assert_eq!(snap.effective_digest_at(at(10)), 0);
        assert!(!snap.apply_response(7, &full_response(&[(99, 99)], 99), at(20)));
        assert!(!snap.apply_response(7, &unchanged, at(20)));
        assert_eq!(snap.last_success(), Some(t0));
        assert!(snap.map().contains_key(&99));
        assert_eq!(snap.map()[&99], quality_row(&[(100, 25, None)]));

        // A full response from the new center recovers freshness even
        // with identical content and digest.
        let before = snap.generation();
        assert!(snap.apply_response(9, &full_response(&[(99, 25)], 42), at(30)));
        assert!(snap.is_fresh_at(at(30)));
        assert_eq!(snap.generation(), before + 1);
    }

    #[test]
    fn quality_map_periodic_full_refresh() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let unchanged = GetGlobalPeerMapResponse::default();

        let mut snap = MapSnapshot::new();
        assert!(snap.observe_center(7, t0));
        assert!(snap.apply_response(7, &full_response(&[(99, 25)], 42), t0));
        let generation0 = snap.generation();
        assert_eq!(snap.last_full(), Some(t0));
        assert_eq!(snap.request_digest_at(t0), 42);

        // Legacy periodic full sync: the request digest resets once
        // the last full map is more than 120 s old (as_secs), separate
        // from the 180 s freshness expiry. Unchanged successes do not
        // move last_full, so the reset stays due.
        assert!(snap.apply_response(7, &unchanged, at(100)));
        assert_eq!(snap.generation(), generation0);
        assert_eq!(snap.last_full(), Some(t0));
        assert_eq!(snap.request_digest_at(at(120)), 42);
        assert_eq!(snap.request_digest_at(at(121)), 0);
        // Still fresh with the public digest intact: only the next
        // fetch request is forced back to a full response.
        assert!(snap.is_fresh_at(at(121)));
        assert_eq!(snap.effective_digest_at(at(121)), 42);

        // A failed refresh leaves last_full untouched, so the next
        // fetch still requests a full map (retry).
        assert_eq!(snap.request_digest_at(at(122)), 0);
        assert_eq!(snap.last_full(), Some(t0));

        // An unchanged success extends 180 s freshness from itself
        // while the periodic full request remains due.
        assert!(snap.apply_response(7, &unchanged, at(140)));
        assert_eq!(snap.last_success(), Some(at(140)));
        assert_eq!(snap.last_full(), Some(t0));
        assert_eq!(snap.request_digest_at(at(140)), 0);
        assert!(snap.is_fresh_at(at(319)));
        assert!(snap.is_stale_at(at(320)));

        // The identical full response is accepted, moves last_full,
        // and does not bump the generation (no rebuild).
        assert!(snap.apply_response(7, &full_response(&[(99, 25)], 42), at(150)));
        assert_eq!(snap.generation(), generation0);
        assert_eq!(snap.last_full(), Some(at(150)));
        assert_eq!(snap.request_digest_at(at(150)), 42);
        assert_eq!(snap.request_digest_at(at(270)), 42);
        assert_eq!(snap.request_digest_at(at(271)), 0);
    }
}
