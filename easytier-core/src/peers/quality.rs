use std::collections::VecDeque;

use easytier_proto::{common::Flags, peer_rpc::RoutingQualityProfile};

/// Wire version of [`RoutingQualityProfile`] published with quality reports.
/// Version 2 prices each edge with its source peer's published weights.
/// Version 1 builds require uniform weights and drop to latency-first for
/// every destination on a mismatch. If the two counted each other as quality
/// relays, a packet could bounce between a quality-routing and a
/// latency-routing peer, so each must see the other's profile as unsupported.
pub(crate) const ROUTING_QUALITY_PROFILE_VERSION: u32 = 2;

/// Minimum completed attempts before probe loss is reported instead of unknown.
pub(crate) const MIN_PROBE_ATTEMPTS_FOR_LOSS: u32 = 20;

/// Successful pong samples in the tail-latency window used for scoring.
pub(crate) const QUALITY_RTT_WINDOW_SIZE: u32 = 100;

/// Fraction of the tail window averaged for the scored RTT: the slowest 10%.
pub(crate) const QUALITY_RTT_TAIL_DIVISOR: u32 = 10;

/// Probe intervals retained for the transport retransmission loss estimate.
pub(crate) const TRANSPORT_LOSS_WINDOW: usize = 100;

/// Minimum segments over the transport window before a loss ratio is reported.
pub(crate) const MIN_TRANSPORT_SEGMENTS_FOR_LOSS: u64 = 20;

/// Minimum RTT at or above which a successful probe counts as a stall on a
/// reliable transport and starts recovery probation.
pub(crate) const STALL_PROBE_RTT_US: u64 = 500_000;

/// A slow probe must also exceed the link's usual average RTT by this factor.
pub(crate) const STALL_PROBE_RTT_MULTIPLE: u64 = 5;

/// Tail elevation relative to the window average; above minor jitter so
/// single extreme samples still age out fast without pinning idle links.
pub(crate) const TAIL_ELEVATED_RTT_MULTIPLE: u64 = 4;

/// Largest hop penalty counted when a peer compares its own links with each
/// other or with their last report. Equals the default hop penalty.
const MAX_LINK_COMPARISON_HOP_PENALTY: u32 = 5;

/// Probe RTT that counts as a stall for a link whose usual round trip is
/// `avg_rtt_us`: at least [`STALL_PROBE_RTT_US`] and
/// [`STALL_PROBE_RTT_MULTIPLE`] times its usual ping, so one lost packet on
/// a long path does not look like a stall.
pub(crate) fn stall_probe_threshold_us(avg_rtt_us: u64) -> u64 {
    STALL_PROBE_RTT_US.max(avg_rtt_us.saturating_mul(STALL_PROBE_RTT_MULTIPLE))
}

/// Scoring profile for quality-first routing, resolved from instance flags
/// or decoded from a peer's published row. It prices only the outgoing links
/// of the peer that owns it; peers of one network may use different values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QualityProfile {
    pub weight: u32,
    pub hop_penalty: u32,
}

impl QualityProfile {
    /// Builds the profile from resolved flags (`Flags::defaults()` patched by
    /// configuration, never raw protobuf zero values). Disabled quality
    /// routing has no profile.
    pub(crate) fn from_flags(flags: &Flags) -> Option<Self> {
        flags.quality_first.then_some(Self {
            weight: flags.quality_loss_weight,
            hop_penalty: flags.quality_hop_penalty,
        })
    }

    /// Wire form of this profile, tagged with the current routing version.
    pub(crate) fn to_wire_profile(self) -> RoutingQualityProfile {
        RoutingQualityProfile {
            version: ROUTING_QUALITY_PROFILE_VERSION,
            weight: self.weight,
            hop_penalty: self.hop_penalty,
        }
    }

    /// Validated profile from a wire form: only the current version and
    /// the configured value ranges (weight 1-100, hop penalty 0-1,000)
    /// are accepted; anything else is not a usable profile.
    pub(crate) fn from_wire_profile(wire: &RoutingQualityProfile) -> Option<Self> {
        (wire.version == ROUTING_QUALITY_PROFILE_VERSION
            && (1..=100).contains(&wire.weight)
            && wire.hop_penalty <= 1000)
            .then_some(Self {
                weight: wire.weight,
                hop_penalty: wire.hop_penalty,
            })
    }

    /// Profile for relative ("10% better") checks between this peer's own
    /// links. The hop penalty is the same on both sides, so a large one, set
    /// to keep relay traffic away, would hide real differences between links.
    /// Up to the default it stays in, damping tiny changes on fast links.
    pub(crate) fn for_link_comparison(self) -> Self {
        Self {
            hop_penalty: self.hop_penalty.min(MAX_LINK_COMPARISON_HOP_PENALTY),
            ..self
        }
    }

    /// `hop_penalty + rtt_ms + round_half_up(weight * loss_bps^2 / 10000)`.
    /// Absent loss adds no penalty. Wide arithmetic keeps a maximum RTT plus
    /// the maximum penalty from overflowing narrower types.
    pub(crate) fn score(self, rtt_ms: u32, loss_bps: Option<u32>) -> u64 {
        let loss_penalty = loss_bps
            .map(|bps| {
                let bps = u128::from(bps);
                let penalty = (u128::from(self.weight) * bps * bps + 5000) / 10000;
                u64::try_from(penalty).unwrap_or(u64::MAX)
            })
            .unwrap_or(0);
        u64::from(self.hop_penalty)
            .saturating_add(u64::from(rtt_ms))
            .saturating_add(loss_penalty)
    }
}

/// One coherent probe observation for a connection: scored tail RTT, the
/// window average used to detect elevated tails, and combined link loss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LinkSample {
    /// Mean of the slowest 10% of recent successful pongs, in microseconds.
    pub rtt_us: u64,
    /// Average of the same tail window, in microseconds.
    pub avg_rtt_us: u64,
    /// Probe loss combined with transport retransmission loss by `max`.
    pub loss_bps: Option<u32>,
}

fn probe_loss_bps(attempts: (u32, u32)) -> Option<u32> {
    let (attempt_count, failures) = attempts;
    (attempt_count >= MIN_PROBE_ATTEMPTS_FOR_LOSS).then(|| {
        // Nearest basis point, half up: round(failures * 10000 / attempts).
        let bps = (u64::from(failures) * 10_000 + u64::from(attempt_count) / 2)
            / u64::from(attempt_count);
        u32::try_from(bps).unwrap_or(u32::MAX)
    })
}

impl LinkSample {
    /// Builds a sample from the tail-window slowest-decile average and the
    /// window average, probe attempts `(count, failures)`, and an optional
    /// transport retransmission loss. Without a measured RTT there is no
    /// sample; probe loss stays unknown until [`MIN_PROBE_ATTEMPTS_FOR_LOSS`]
    /// attempts. Transport loss is used as-is when present and valid, so TCP
    /// loss is visible before warm-up.
    pub(crate) fn from_measurements(
        tail_rtt_us: Option<u32>,
        avg_rtt_us: u32,
        attempts: (u32, u32),
        transport_loss_bps: Option<u32>,
    ) -> Option<Self> {
        let rtt_us = u64::from(tail_rtt_us?);
        let probe_loss = probe_loss_bps(attempts);
        let transport_loss = transport_loss_bps.filter(|bps| *bps <= 10_000);
        let loss_bps = match (probe_loss, transport_loss) {
            (Some(probe), Some(transport)) => Some(probe.max(transport)),
            (probe, transport) => probe.or(transport),
        };
        Some(Self {
            rtt_us,
            avg_rtt_us: u64::from(avg_rtt_us),
            loss_bps,
        })
    }

    /// Whole milliseconds for scoring, floored at 1 ms for a measured RTT.
    pub(crate) fn rtt_ms(&self) -> u32 {
        let rtt_ms = self.rtt_us / 1000;
        u32::try_from(rtt_ms.clamp(1, u64::from(u32::MAX))).unwrap_or(u32::MAX)
    }

    /// Whole milliseconds of the window average, for path-latency display.
    pub(crate) fn avg_rtt_ms(&self) -> u32 {
        let rtt_ms = self.avg_rtt_us / 1000;
        u32::try_from(rtt_ms.clamp(1, u64::from(u32::MAX))).unwrap_or(u32::MAX)
    }

    /// Tail far above the window average, elevated enough to keep probing
    /// fast so slow samples age out without keeping mildly jittery links
    /// fast forever.
    pub(crate) fn tail_is_elevated(&self) -> bool {
        self.rtt_us >= self.avg_rtt_us.saturating_mul(TAIL_ELEVATED_RTT_MULTIPLE)
    }
}

/// Window of cumulative transport-counter deltas mapped to a round-trip
/// loss estimate (`1 - (1 - p)^2` of the one-way retransmission ratio).
#[derive(Debug, Default)]
pub(crate) struct TransportLossWindow {
    entries: VecDeque<(u64, u64)>,
}

impl TransportLossWindow {
    pub(crate) fn record(&mut self, retransmitted_segments: u64, sent_segments: u64) {
        if retransmitted_segments == 0 && sent_segments == 0 {
            return;
        }
        if self.entries.len() >= TRANSPORT_LOSS_WINDOW {
            self.entries.pop_front();
        }
        self.entries
            .push_back((retransmitted_segments, sent_segments));
    }

    pub(crate) fn loss_bps(&self) -> Option<u32> {
        let mut retransmitted = 0u64;
        let mut sent = 0u64;
        for &(retrans, segments) in &self.entries {
            retransmitted = retransmitted.saturating_add(retrans);
            sent = sent.saturating_add(segments);
        }
        if sent < MIN_TRANSPORT_SEGMENTS_FOR_LOSS {
            return None;
        }
        let outgoing_bps = (retransmitted.saturating_mul(10_000) + sent / 2) / sent;
        Some(round_trip_loss_bps(
            u32::try_from(outgoing_bps.min(10_000)).unwrap_or(10_000),
        ))
    }
}

/// Converts one-direction retransmission loss `p` into the two-direction loss
/// a UDP probe sees: `1 - (1 - p)^2 = 2p - p^2`.
fn round_trip_loss_bps(outgoing_bps: u32) -> u32 {
    let outgoing = u64::from(outgoing_bps.min(10_000));
    let remaining = 10_000 - outgoing;
    let remaining_sq = (remaining * remaining + 5_000) / 10_000;
    u32::try_from(10_000 - remaining_sq).unwrap_or(10_000)
}

#[cfg(test)]
mod tests {
    use easytier_proto::{common::Flags, peer_rpc::RoutingQualityProfile};

    use super::*;
    use crate::tunnel::stats::WindowLatency;

    #[test]
    fn quality_score_examples() {
        let profile = QualityProfile {
            weight: 2,
            hop_penalty: 5,
        };
        let scores: Vec<u64> = [0, 100, 400, 500, 1000]
            .into_iter()
            .map(|loss_bps| profile.score(10, Some(loss_bps)))
            .collect();
        assert_eq!(scores, [15, 17, 47, 65, 215]);

        // No measured loss means no loss penalty.
        assert_eq!(profile.score(10, None), 15);

        // W=2, b=50: 2 * 50^2 / 10000 = 0.5, which rounds half up to 1.
        assert_eq!(profile.score(10, Some(50)), 16);
        assert_eq!(
            QualityProfile {
                weight: 2,
                hop_penalty: 0,
            }
            .score(0, Some(50)),
            1
        );

        // W=100, H=0, b=10000: penalty is 1,000,000 added to i32::MAX ms
        // without overflowing 32-bit arithmetic.
        assert_eq!(
            QualityProfile {
                weight: 100,
                hop_penalty: 0,
            }
            .score(i32::MAX as u32, Some(10000)),
            i32::MAX as u64 + 1_000_000
        );

        // Resolved flags come from Flags::defaults(), not protobuf zeros.
        assert_eq!(QualityProfile::from_flags(&Flags::defaults()), None);
        let mut enabled = Flags::defaults();
        enabled.quality_first = true;
        assert_eq!(
            QualityProfile::from_flags(&enabled),
            Some(QualityProfile {
                weight: 2,
                hop_penalty: 5,
            })
        );
        let mut explicit = Flags::defaults();
        explicit.quality_first = true;
        explicit.quality_loss_weight = 100;
        explicit.quality_hop_penalty = 0;
        assert_eq!(
            QualityProfile::from_flags(&explicit),
            Some(QualityProfile {
                weight: 100,
                hop_penalty: 0,
            })
        );
    }

    #[test]
    fn quality_profile_wire_mapping() {
        let profile = QualityProfile {
            weight: 2,
            hop_penalty: 5,
        };
        let wire = profile.to_wire_profile();
        assert_eq!(
            wire,
            RoutingQualityProfile {
                version: 2,
                weight: 2,
                hop_penalty: 5,
            }
        );
        assert_eq!(QualityProfile::from_wire_profile(&wire), Some(profile));

        // Boundary values of the validated ranges round-trip.
        for wire in [
            RoutingQualityProfile {
                version: 2,
                weight: 1,
                hop_penalty: 0,
            },
            RoutingQualityProfile {
                version: 2,
                weight: 100,
                hop_penalty: 1000,
            },
        ] {
            assert_eq!(
                QualityProfile::from_wire_profile(&wire),
                Some(QualityProfile {
                    weight: wire.weight,
                    hop_penalty: wire.hop_penalty,
                })
            );
        }

        // Other versions and out-of-range values are not profiles.
        for wire in [
            RoutingQualityProfile {
                version: 0,
                weight: 2,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 1,
                weight: 2,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 3,
                weight: 2,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 2,
                weight: 0,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 2,
                weight: 101,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 2,
                weight: 2,
                hop_penalty: 1001,
            },
        ] {
            assert_eq!(QualityProfile::from_wire_profile(&wire), None);
        }
    }

    fn sample_from(latency: &WindowLatency, loss_window: &WindowLatency) -> Option<LinkSample> {
        LinkSample::from_measurements(
            latency.slowest_average_latency_us(QUALITY_RTT_TAIL_DIVISOR),
            latency.get_latency_us::<u32>(),
            loss_window.snapshot(),
            None,
        )
    }

    #[test]
    fn quality_probe_window() {
        let latency = WindowLatency::new(QUALITY_RTT_WINDOW_SIZE);
        let loss_window = WindowLatency::new(100);
        let record = |latency: &WindowLatency,
                      loss_window: &WindowLatency,
                      pong_rtt_us: Option<u32>,
                      failed: bool| {
            if let Some(rtt_us) = pong_rtt_us {
                latency.record_latency(rtt_us);
            }
            loss_window.record_latency(u32::from(failed));
        };

        // No measured RTT means no sample at all, however many attempts fail.
        for _ in 0..20 {
            record(&latency, &loss_window, None, true);
        }
        assert_eq!(sample_from(&latency, &loss_window), None);

        // Warm-up: measured RTT but fewer than 20 completed attempts leaves
        // loss unknown, not zero.
        let latency = WindowLatency::new(QUALITY_RTT_WINDOW_SIZE);
        let loss_window = WindowLatency::new(100);
        record(&latency, &loss_window, Some(10_000), false);
        for _ in 0..18 {
            record(&latency, &loss_window, None, false);
        }
        assert_eq!(
            sample_from(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: None,
            })
        );

        // 1 failure in 20 attempts is 500 bps.
        record(&latency, &loss_window, None, true);
        assert_eq!(
            sample_from(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: Some(500),
            })
        );

        // 1 failure in 21 attempts rounds to the nearest basis point: 476.
        record(&latency, &loss_window, None, false);
        assert_eq!(
            sample_from(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: Some(476),
            })
        );

        // 1 failure in 100 attempts is 100 bps.
        for _ in 0..79 {
            record(&latency, &loss_window, None, false);
        }
        assert_eq!(
            sample_from(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: Some(100),
            })
        );

        // Once the failure is evicted from the most-recent-100 window, loss
        // is measured zero, which remains distinct from unknown above.
        for _ in 0..100 {
            record(&latency, &loss_window, None, false);
        }
        let recovered = sample_from(&latency, &loss_window);
        assert_eq!(
            recovered,
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: Some(0),
            })
        );
        assert_eq!(recovered.unwrap().rtt_ms(), 10);
    }

    #[test]
    fn tail_elevation_requires_multiple_of_average_not_minor_jitter() {
        let sample = |tail_us: u64, avg_us: u64| LinkSample {
            rtt_us: tail_us,
            avg_rtt_us: avg_us,
            loss_bps: Some(0),
        };
        assert!(sample(3_000_000, 20_000).tail_is_elevated());
        assert!(sample(750_000, 150_000).tail_is_elevated());
        assert!(sample(600_000, 150_000).tail_is_elevated());
        assert!(!sample(599_999, 150_000).tail_is_elevated());
        assert!(!sample(500_000, 500_000).tail_is_elevated());
        assert!(sample(300_000, 50_000).tail_is_elevated());
        assert!(!sample(199_999, 50_000).tail_is_elevated());
        assert!(!sample(100_000, 40_000).tail_is_elevated());
        assert!(!sample(70_000, 40_000).tail_is_elevated());
        assert!(!sample(20_000, 20_000).tail_is_elevated());
    }

    #[test]
    fn slowest_decile_average_smooths_transient_slow_samples() {
        let latency = WindowLatency::new(QUALITY_RTT_WINDOW_SIZE);
        let sample = || {
            LinkSample::from_measurements(
                latency.slowest_average_latency_us(QUALITY_RTT_TAIL_DIVISOR),
                latency.get_latency_us::<u32>(),
                (0, 0),
                None,
            )
            .unwrap()
        };

        for _ in 0..QUALITY_RTT_WINDOW_SIZE {
            latency.record_latency(20_000);
        }
        let clean = sample();
        assert_eq!((clean.rtt_us, clean.avg_rtt_us), (20_000, 20_000));

        // One 200 ms resend in 100 samples: scoring sees 38 ms, not 200 ms.
        latency.record_latency(200_000);
        let one_slow = sample();
        assert_eq!(one_slow.rtt_us, 38_000);
        assert_eq!(one_slow.avg_rtt_us, 21_800);
        assert!(!one_slow.tail_is_elevated());

        // A second slow sample raises the slowest-decile average smoothly
        // without keeping the link in fast probing.
        latency.record_latency(200_000);
        let two_slow = sample();
        assert_eq!(two_slow.rtt_us, 56_000);
        assert_eq!(two_slow.avg_rtt_us, 23_600);
        assert!(!two_slow.tail_is_elevated());

        // A 3 s stall still contributes through the slowest decile and marks
        // the tail elevated so fast probing ages it out.
        for _ in 0..8 {
            latency.record_latency(3_000_000);
        }
        let stalled = sample();
        assert_eq!(stalled.rtt_us, 2_440_000);
        assert!(stalled.tail_is_elevated());
    }

    #[test]
    fn combined_loss_uses_max_of_probe_and_transport() {
        let sample = |attempts: (u32, u32), transport: Option<u32>| {
            LinkSample::from_measurements(Some(10_000), 10_000, attempts, transport)
        };
        assert_eq!(
            sample((0, 0), Some(1000)).unwrap().loss_bps,
            Some(1000),
            "transport loss is available before probe warm-up"
        );
        assert_eq!(
            sample((25, 5), Some(1000)).unwrap().loss_bps,
            Some(2000),
            "probe loss dominates transport loss"
        );
        assert_eq!(
            sample((25, 5), Some(2500)).unwrap().loss_bps,
            Some(2500),
            "transport loss dominates probe loss"
        );
        assert_eq!(sample((25, 0), Some(10_001)).unwrap().loss_bps, Some(0));
        assert_eq!(sample((25, 0), None).unwrap().loss_bps, Some(0));
        assert_eq!(sample((5, 0), Some(1000)).unwrap().loss_bps, Some(1000));
        assert_eq!(sample((5, 0), None).unwrap().loss_bps, None);
    }

    #[test]
    fn transport_loss_window_thresholds_rounding_cap_and_rollover() {
        let mut window = TransportLossWindow::default();
        assert_eq!(window.loss_bps(), None);

        // Below the minimum denominator stays unknown, not zero.
        window.record(1, 19);
        assert_eq!(window.loss_bps(), None);

        // 2 retrans / 20 segments = 10% outgoing -> 19% round-trip loss.
        window.record(1, 1);
        assert_eq!(window.loss_bps(), Some(1900));

        // 1/21 = 476 bps outgoing -> 1 - (1 - 476/10000)^2 = 929 bps.
        let mut window = TransportLossWindow::default();
        window.record(1, 21);
        assert_eq!(window.loss_bps(), Some(929));

        // Extreme ratios cap at 100%.
        let mut window = TransportLossWindow::default();
        window.record(100, 20);
        assert_eq!(window.loss_bps(), Some(10_000));

        // The window drops the oldest entries once full.
        let mut window = TransportLossWindow::default();
        window.record(10, 100);
        for _ in 0..(TRANSPORT_LOSS_WINDOW - 1) {
            window.record(0, 100);
        }
        assert_eq!(window.loss_bps(), Some(20));
        window.record(0, 100);
        assert_eq!(window.loss_bps(), Some(0));
    }

    #[test]
    fn transport_loss_converts_outgoing_to_round_trip() {
        for (outgoing_bps, expected_bps) in [(0, 0), (100, 199), (1000, 1900), (10_000, 10_000)] {
            let mut window = TransportLossWindow::default();
            window.record(outgoing_bps, 10_000);
            assert_eq!(window.loss_bps(), Some(expected_bps), "{outgoing_bps}");
        }
    }
}
