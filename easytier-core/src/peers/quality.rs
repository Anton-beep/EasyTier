use std::collections::VecDeque;

use easytier_proto::{common::Flags, peer_rpc::RoutingQualityProfile};

/// Wire version of [`RoutingQualityProfile`] published with quality reports.
/// Version 2 scores the p95 RTT input and combined probe/transport loss.
pub(crate) const ROUTING_QUALITY_PROFILE_VERSION: u32 = 2;

/// Minimum completed attempts before probe loss is reported instead of unknown.
pub(crate) const MIN_PROBE_ATTEMPTS_FOR_LOSS: u32 = 20;

/// Successful pong samples in the tail-latency window used for scoring.
pub(crate) const QUALITY_RTT_WINDOW_SIZE: u32 = 32;

/// Probe intervals retained for the transport retransmission loss estimate.
pub(crate) const TRANSPORT_LOSS_WINDOW: usize = 100;

/// Minimum segments over the transport window before a loss ratio is reported.
pub(crate) const MIN_TRANSPORT_SEGMENTS_FOR_LOSS: u64 = 20;

const TAIL_SPIKE_FLOOR_US: u64 = 500_000;
const TAIL_SPIKE_RATIO: u64 = 4;

/// Scoring profile for quality-first routing, resolved from instance flags.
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
/// window average used to detect a spike, and combined link loss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LinkSample {
    /// Nearest-rank p95 of recent successful pongs, in microseconds.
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
    /// Builds a sample from the tail-window p95 and average, probe attempts
    /// `(count, failures)`, and an optional transport retransmission loss.
    /// Without a measured RTT there is no sample; probe loss stays unknown
    /// until [`MIN_PROBE_ATTEMPTS_FOR_LOSS`] attempts. Transport loss is used
    /// as-is when present and valid, so TCP loss is visible before warm-up.
    pub(crate) fn from_measurements(
        p95_rtt_us: Option<u32>,
        avg_rtt_us: u32,
        attempts: (u32, u32),
        transport_loss_bps: Option<u32>,
    ) -> Option<Self> {
        let rtt_us = u64::from(p95_rtt_us?);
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

    /// A recent tail spike relative to the window average, with a floor so
    /// ordinary jitter on low-RTT links does not trigger recovery probation.
    pub(crate) fn has_tail_spike(&self) -> bool {
        self.rtt_us >= TAIL_SPIKE_FLOOR_US
            && self.rtt_us >= self.avg_rtt_us.saturating_mul(TAIL_SPIKE_RATIO)
    }
}

/// Window of cumulative transport-counter deltas mapped to a loss ratio.
#[derive(Debug, Default)]
pub(crate) struct TransportLossWindow {
    entries: VecDeque<(u32, u32)>,
}

impl TransportLossWindow {
    pub(crate) fn record(&mut self, retransmitted_segments: u32, sent_segments: u32) {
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
            retransmitted = retransmitted.saturating_add(u64::from(retrans));
            sent = sent.saturating_add(u64::from(segments));
        }
        if sent < MIN_TRANSPORT_SEGMENTS_FOR_LOSS {
            return None;
        }
        let bps = (retransmitted.saturating_mul(10_000) + sent / 2) / sent;
        Some(u32::try_from(bps.min(10_000)).unwrap_or(10_000))
    }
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

        // Older or newer versions and out-of-range values are not profiles.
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
            latency.percentile_latency_us(95),
            latency.get_latency_us::<u32>(),
            loss_window.snapshot(),
            None,
        )
    }

    #[test]
    fn quality_probe_window() {
        let latency = WindowLatency::new(32);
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
        let latency = WindowLatency::new(32);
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
    fn tail_spike_uses_floor_and_ratio_against_average() {
        let sample = |p95_us: u64, avg_us: u64| LinkSample {
            rtt_us: p95_us,
            avg_rtt_us: avg_us,
            loss_bps: Some(0),
        };
        assert!(!sample(300_000, 50_000).has_tail_spike());
        assert!(sample(500_000, 50_000).has_tail_spike());
        assert!(sample(3_000_000, 50_000).has_tail_spike());
        assert!(!sample(1_500_000, 500_000).has_tail_spike());
        assert!(sample(2_000_000, 500_000).has_tail_spike());
    }

    #[test]
    fn tail_spike_from_real_window_needs_two_slow_samples() {
        let latency = WindowLatency::new(QUALITY_RTT_WINDOW_SIZE);
        let sample = || {
            LinkSample::from_measurements(
                latency.percentile_latency_us(95),
                latency.get_latency_us::<u32>(),
                (0, 0),
                None,
            )
            .unwrap()
        };

        // 31 normal samples and one lone 3 s stall: nearest-rank p95 is still
        // the largest normal sample, so neither score nor probation reacts.
        for _ in 0..31 {
            latency.record_latency(20_000);
        }
        latency.record_latency(3_000_000);
        let lone = sample();
        assert_eq!(lone.rtt_us, 20_000);
        assert!(!lone.has_tail_spike());

        // A second slow sample reaches p95 (30 normal + 2 slow in 32 samples),
        // with the matching window average.
        latency.record_latency(3_000_000);
        let spiked = sample();
        assert_eq!(spiked.rtt_us, 3_000_000);
        assert_eq!(spiked.avg_rtt_us, 206_250);
        assert!(spiked.has_tail_spike());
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

        // 2 retrans / 20 segments = 1000 bps.
        window.record(1, 1);
        assert_eq!(window.loss_bps(), Some(1000));

        // Round half up: 1 retrans / 21 segments from a fresh window = 476.
        let mut window = TransportLossWindow::default();
        window.record(1, 21);
        assert_eq!(window.loss_bps(), Some(476));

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
        assert_eq!(window.loss_bps(), Some(10));
        window.record(0, 100);
        assert_eq!(window.loss_bps(), Some(0));
    }
}
