use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwapOption;
use rand::{Rng, thread_rng};
use tokio::{
    sync::{broadcast, mpsc::error::TrySendError},
    task::JoinSet,
};

use crate::{
    config::PeerId,
    foundation::time::{Instant, Interval, interval, timeout},
    packet::{PacketType, ZCPacket},
    peers::{
        conn::peer_conn_liveness::PeerConnLiveness,
        context::ArcPeerContext,
        error::Error,
        quality::{
            LinkSample, QUALITY_RTT_TAIL_DIVISOR, TransportLossWindow, stall_probe_threshold_us,
        },
    },
    socket::tcp::{TcpRetransmitCounters, TcpRetransmitStats},
    tunnel::{
        mpsc::MpscTunnelSender,
        stats::{Throughput, WindowLatency},
    },
};

#[derive(Debug)]
enum PingResponse {
    Pong(u128),
    LivenessEcho,
}

const QUEUE_RTT_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Wait for one ping response. A probe that exceeds it stalled for at
/// least this long, so this value is also the RTT evidence a timeout
/// contributes; the two must not drift apart.
const PONG_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const QUEUE_RTT_MULTIPLIER: u32 = 2;
const MIN_QUEUE_DELAY_US: u32 = 50_000;

#[derive(Default)]
struct QueueDelayEstimate {
    samples: VecDeque<(Instant, u32)>,
    baseline_us: Option<u32>,
}

impl QueueDelayEstimate {
    fn record(&mut self, now: Instant, rtt_us: u32) -> u32 {
        while self
            .samples
            .front()
            .is_some_and(|(time, _)| now.duration_since(*time) >= QUEUE_RTT_WINDOW)
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, rtt_us));

        let minimum_us = self
            .samples
            .iter()
            .map(|(_, sample)| *sample)
            .min()
            .unwrap();
        let baseline_us = match self.baseline_us {
            Some(previous) if minimum_us > previous => {
                previous + (minimum_us - previous).div_ceil(8)
            }
            _ => minimum_us,
        };
        self.baseline_us = Some(baseline_us);
        baseline_us
            .saturating_mul(QUEUE_RTT_MULTIPLIER)
            .max(MIN_QUEUE_DELAY_US)
    }
}

struct PingIntervalController {
    throughput: Arc<Throughput>,
    loss_counter: Arc<AtomicU32>,

    interval: Interval,
    max_interval: Duration,

    logic_time: u64,
    last_send_logic_time: u64,

    backoff_idx: i32,
    max_backoff_idx: i32,

    last_throughput: Throughput,
}

impl std::fmt::Debug for PingIntervalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingIntervalController")
            .field("throughput", &self.throughput)
            .field("loss_counter", &self.loss_counter)
            .field("logic_time", &self.logic_time)
            .field("last_send_logic_time", &self.last_send_logic_time)
            .field("backoff_idx", &self.backoff_idx)
            .field("max_backoff_idx", &self.max_backoff_idx)
            .field("max_interval", &self.max_interval)
            .field("last_throughput", &self.last_throughput)
            .finish()
    }
}

impl PingIntervalController {
    fn new(
        throughput: Arc<Throughput>,
        loss_counter: Arc<AtomicU32>,
        max_interval: Duration,
    ) -> Self {
        let last_throughput = (*throughput).clone();

        Self {
            throughput,
            loss_counter,
            interval: interval(Duration::from_secs(1)),
            max_interval,
            logic_time: 0,
            last_send_logic_time: 0,

            backoff_idx: 0,
            max_backoff_idx: 5,

            last_throughput,
        }
    }

    async fn tick(&mut self) {
        self.interval.tick().await;
        self.logic_time += 1;
    }

    fn tx_increase(&self) -> bool {
        self.throughput.tx_packets() > self.last_throughput.tx_packets()
    }

    fn rx_increase(&self) -> bool {
        self.throughput.rx_packets() > self.last_throughput.rx_packets()
    }

    fn should_send_ping(&mut self) -> bool {
        if self.loss_counter.load(Ordering::Relaxed) > 0 {
            self.backoff_idx = 0;
        } else if self.tx_increase() && !self.rx_increase() {
            // if tx increase but rx not increase, we should do pingpong more frequently
            self.backoff_idx = 0;
        }

        self.last_throughput = (*self.throughput).clone();

        let send_interval = Duration::from_secs(1 << self.backoff_idx).min(self.max_interval);
        if Duration::from_secs(self.logic_time - self.last_send_logic_time) < send_interval {
            return false;
        }

        self.backoff_idx = std::cmp::min(self.backoff_idx + 1, self.max_backoff_idx);

        // use this makes two peers not pingpong at the same time
        if self.backoff_idx > self.max_backoff_idx - 2 && thread_rng().gen_bool(0.2) {
            self.backoff_idx -= 1;
        }

        self.last_send_logic_time = self.logic_time;
        true
    }
}

struct TransportLossTracker {
    stats: Option<Arc<dyn TcpRetransmitStats>>,
    last: Option<TcpRetransmitCounters>,
    window: TransportLossWindow,
}

impl TransportLossTracker {
    fn new(stats: Option<Arc<dyn TcpRetransmitStats>>) -> Self {
        Self {
            stats,
            last: None,
            window: TransportLossWindow::default(),
        }
    }

    fn sample(&mut self) -> Option<u32> {
        if let Some(stats) = &self.stats
            && let Some(current) = stats.counters()
        {
            if let Some(previous) = self.last {
                self.window.record(
                    current
                        .retransmitted_segments
                        .wrapping_sub(previous.retransmitted_segments),
                    current.sent_segments.wrapping_sub(previous.sent_segments),
                );
            }
            self.last = Some(current);
        }
        self.window.loss_bps()
    }
}

pub struct PeerConnPinger {
    pub(super) fast_ping: Arc<AtomicBool>,
    my_peer_id: PeerId,
    peer_id: PeerId,
    sink: MpscTunnelSender,
    ctrl_sender: broadcast::Sender<ZCPacket>,
    latency_stats: Arc<WindowLatency>,
    rtt_tail_stats: Arc<WindowLatency>,
    transport_loss: TransportLossTracker,
    stall_epoch: Option<Arc<AtomicU64>>,
    stall_evidence_us: Option<Arc<AtomicU32>>,
    stall_notify: Option<Arc<tokio::sync::Notify>>,
    loss_rate_stats: Arc<AtomicU32>,
    quality_sample: Arc<ArcSwapOption<LinkSample>>,
    throughput_stats: Arc<Throughput>,
    context: ArcPeerContext,
    network_name: String,
    liveness: PeerConnLiveness,
    max_interval: Duration,
}

impl std::fmt::Debug for PeerConnPinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnPinger")
            .field("my_peer_id", &self.my_peer_id)
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

impl PeerConnPinger {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        my_peer_id: PeerId,
        peer_id: PeerId,
        sink: MpscTunnelSender,
        ctrl_sender: broadcast::Sender<ZCPacket>,
        latency_stats: Arc<WindowLatency>,
        rtt_tail_stats: Arc<WindowLatency>,
        loss_rate_stats: Arc<AtomicU32>,
        quality_sample: Arc<ArcSwapOption<LinkSample>>,
        throughput_stats: Arc<Throughput>,
        context: ArcPeerContext,
        network_name: String,
        liveness: PeerConnLiveness,
        max_interval: Duration,
    ) -> Self {
        Self {
            my_peer_id,
            fast_ping: Arc::new(AtomicBool::new(false)),
            peer_id,
            sink,
            latency_stats,
            rtt_tail_stats,
            transport_loss: TransportLossTracker::new(None),
            stall_epoch: None,
            stall_evidence_us: None,
            stall_notify: None,
            ctrl_sender,
            loss_rate_stats,
            quality_sample,
            throughput_stats,
            context,
            network_name,
            liveness,
            max_interval,
        }
    }

    pub(super) fn with_tcp_retransmit_stats(
        mut self,
        stats: Option<Arc<dyn TcpRetransmitStats>>,
    ) -> Self {
        self.transport_loss = TransportLossTracker::new(stats);
        self
    }

    pub(super) fn with_stall_epoch(mut self, stall_epoch: Option<Arc<AtomicU64>>) -> Self {
        self.stall_epoch = stall_epoch;
        self
    }

    pub(super) fn with_stall_evidence(mut self, stall_evidence_us: Option<Arc<AtomicU32>>) -> Self {
        self.stall_evidence_us = stall_evidence_us;
        self
    }

    pub(super) fn with_stall_notify(
        mut self,
        stall_notify: Option<Arc<tokio::sync::Notify>>,
    ) -> Self {
        self.stall_notify = stall_notify;
        self
    }

    fn new_ping_packet(my_node_id: PeerId, peer_id: PeerId, seq: u32) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&seq.to_le_bytes());
        packet.fill_peer_manager_hdr(my_node_id, peer_id, PacketType::Ping as u8);
        packet
    }

    async fn do_pingpong_once(
        &self,
        receiver: &mut broadcast::Receiver<ZCPacket>,
        seq: u32,
        liveness_token: Option<u8>,
    ) -> Result<PingResponse, Error> {
        let now = Instant::now();
        // should add seq here. so latency can be calculated more accurately
        let req = Self::new_ping_packet(self.my_peer_id, self.peer_id, seq);
        let req_len = req.buf_len() as u64;
        self.sink.send(req).await?;
        self.context.record_control_tx(&self.network_name, req_len);

        let wait_for_pong = async {
            loop {
                match receiver.recv().await {
                    Ok(p) => {
                        let payload = p.payload();
                        let Ok(seq_buf) = payload[0..4].try_into() else {
                            tracing::debug!("pingpong recv invalid packet, continue");
                            continue;
                        };
                        let resp_seq = u32::from_le_bytes(seq_buf);
                        if resp_seq == seq {
                            break;
                        }
                    }
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "wait ping response error: {:?}",
                            e
                        )));
                    }
                }
            }
            Ok(())
        };
        let resp = timeout(PONG_WAIT_TIMEOUT, async {
            if let Some(token) = liveness_token {
                tokio::select! {
                    ret = wait_for_pong => ret.map(|()| PingResponse::Pong(now.elapsed().as_micros())),
                    () = self.liveness.wait_for_echo(token) => Ok(PingResponse::LivenessEcho),
                }
            } else {
                wait_for_pong
                    .await
                    .map(|()| PingResponse::Pong(now.elapsed().as_micros()))
            }
        })
        .await;

        tracing::trace!(?resp, "wait ping response done");

        if resp.is_err() {
            return Err(Error::WaitRespError(
                "wait ping response timeout".to_owned(),
            ));
        }

        resp.unwrap()
    }

    fn publish_quality_sample(&self, sample: Option<LinkSample>) {
        self.quality_sample.store(sample.map(Arc::new));
    }

    /// Records one completed attempt in the probe windows, publishes the
    /// resulting coherent quality sample, and returns the legacy whole
    /// percent loss fraction. A liveness echo proves reachability but
    /// supplies no RTT; only a matching Pong records latency.
    fn record_probe_result(
        &mut self,
        ret: &Result<PingResponse, Error>,
        loss_window: &WindowLatency,
        loss_counter: &AtomicU32,
    ) -> f64 {
        if let Some(epoch) = &self.stall_epoch {
            let usual_rtt_us = u64::from(self.latency_stats.get_latency_us::<u32>());
            let stall_threshold_us = stall_probe_threshold_us(usual_rtt_us);
            let stalled = match ret {
                Err(_) => true,
                Ok(PingResponse::Pong(latency_us)) => {
                    u64::try_from(*latency_us).unwrap_or(u64::MAX) >= stall_threshold_us
                }
                Ok(PingResponse::LivenessEcho) => false,
            };
            if stalled {
                epoch.fetch_add(1, Ordering::Relaxed);
                if let Some(evidence) = &self.stall_evidence_us {
                    let rtt_us = match ret {
                        Err(_) => PONG_WAIT_TIMEOUT.as_micros() as u32,
                        Ok(PingResponse::Pong(latency_us)) => {
                            u32::try_from(*latency_us).unwrap_or(u32::MAX)
                        }
                        Ok(PingResponse::LivenessEcho) => 0,
                    };
                    if rtt_us > 0 {
                        evidence.fetch_max(rtt_us, Ordering::Relaxed);
                    }
                }
                if let Some(notify) = &self.stall_notify {
                    notify.notify_one();
                }
            } else if let (Some(evidence), Ok(PingResponse::Pong(_))) =
                (&self.stall_evidence_us, ret)
            {
                // A prompt pong is fresh proof the stall is over.
                evidence.store(0, Ordering::Relaxed);
            }
        }

        if let Ok(response) = ret {
            if let PingResponse::Pong(lat) = response {
                self.latency_stats.record_latency(*lat as u32);
                self.rtt_tail_stats.record_latency(*lat as u32);
            }
            loss_window.record_latency(0);
            loss_counter.store(0, Ordering::Relaxed);
        } else {
            loss_window.record_latency(1);
            loss_counter.fetch_add(1, Ordering::Relaxed);
        }

        // This task is the single recording task for these windows, so the
        // snapshots taken here form one coherent sample.
        let sample = LinkSample::from_measurements(
            self.rtt_tail_stats
                .slowest_average_latency_us(QUALITY_RTT_TAIL_DIVISOR),
            self.rtt_tail_stats.get_latency_us::<u32>(),
            loss_window.snapshot(),
            self.transport_loss.sample(),
        );
        self.publish_quality_sample(sample);

        loss_window.get_latency_us()
    }

    pub async fn pingpong(&mut self) {
        let my_node_id = self.my_peer_id;

        // one with 1% precision
        let loss_rate_stats_1 = WindowLatency::new(100);
        // disconnect the connection if lost 5 pingpong consecutively
        let loss_counter = Arc::new(AtomicU32::new(0));
        self.publish_quality_sample(None);

        let (trigger_sender, mut trigger_receiver) = tokio::sync::mpsc::channel(1);
        let mut controller_tasks = JoinSet::new();
        let throughput = self.throughput_stats.clone();
        let controller_loss_counter = loss_counter.clone();
        let max_interval = self.max_interval;
        let fast_ping = self.fast_ping.clone();
        controller_tasks.spawn(async move {
            let mut controller =
                PingIntervalController::new(throughput, controller_loss_counter, max_interval);
            loop {
                controller.tick().await;
                controller.max_interval = if fast_ping.load(Ordering::Relaxed) {
                    Duration::from_secs(1)
                } else {
                    max_interval
                };
                if !controller.should_send_ping() {
                    continue;
                }
                match trigger_sender.try_send(()) {
                    Ok(()) | Err(TrySendError::Full(())) => {}
                    Err(TrySendError::Closed(())) => break,
                }
            }
        });

        let mut req_seq = 0u32;
        let mut queue_delay_estimate = QueueDelayEstimate::default();
        while trigger_receiver.recv().await.is_some() {
            tracing::debug!(
                "pingpong controller send pingpong task, seq: {}, node_id: {}",
                req_seq,
                my_node_id,
            );

            let liveness_token = (loss_counter.load(Ordering::Relaxed) > 0)
                .then(|| self.liveness.start_probe())
                .flatten();
            let mut receiver = self.ctrl_sender.subscribe();
            let ret = self
                .do_pingpong_once(&mut receiver, req_seq, liveness_token)
                .await;
            req_seq = req_seq.wrapping_add(1);

            if let Ok(response) = &ret
                && let PingResponse::Pong(lat) = response
            {
                let rtt_us = *lat as u32;
                let max_delay_us = queue_delay_estimate.record(Instant::now(), rtt_us);
                self.sink.set_max_queue_delay_us(max_delay_us);
            }
            if ret.is_ok()
                && let Some(token) = liveness_token
            {
                self.liveness.finish_probe(token);
            }
            // A liveness echo proves reachability, not prompt delivery of a
            // queued packet. Only a matching Pong supplies an RTT sample.
            let loss_rate_1: f64 =
                self.record_probe_result(&ret, &loss_rate_stats_1, &loss_counter);

            tracing::trace!(
                ?ret,
                ?self,
                ?loss_rate_1,
                "pingpong task recv pingpong_once result"
            );

            tracing::debug!(
                "loss_counter: {:?}, loss_rate_1: {}, node_id: {}",
                loss_counter,
                loss_rate_1,
                my_node_id
            );

            if loss_counter.load(Ordering::Relaxed) >= 5 {
                tracing::warn!(
                    ?ret,
                    ?self,
                    ?loss_rate_1,
                    ?loss_counter,
                    "too many consecutive pingpong failures, closing the connection",
                );
                break;
            }

            self.loss_rate_stats
                .store((loss_rate_1 * 100.0) as u32, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::{
        packet::PacketType,
        peers::conn::peer_conn_liveness::PeerConnLiveness,
        peers::quality::QUALITY_RTT_WINDOW_SIZE,
        peers::test_support::NoopPeerContext,
        tunnel::{
            Tunnel, filter::TunnelWithFilter, mpsc::MpscTunnel, ring::create_ring_tunnel_pair,
        },
    };

    #[test]
    fn queue_delay_uses_recent_minimum_and_adapts_upward_gradually() {
        let start = Instant::now();
        let mut estimate = QueueDelayEstimate::default();
        assert_eq!(estimate.record(start, 90_000), 180_000);
        assert_eq!(
            estimate.record(start + Duration::from_secs(1), 400_000),
            180_000
        );
        assert_eq!(estimate.record(start + QUEUE_RTT_WINDOW, 400_000), 257_500);
        assert_eq!(
            estimate.record(start + QUEUE_RTT_WINDOW + Duration::from_secs(1), 10_000),
            MIN_QUEUE_DELAY_US
        );
    }
    #[tokio::test]
    async fn pong_latency_includes_waiting_for_send_queue_capacity() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (left, right) = create_ring_socket_pair(1);
        let tunnel = MpscTunnel::new(RingTunnel::new(left, None), None);
        let remote = RingTunnel::new(right, None);
        let (mut stream, _sink) = remote.split();
        let sender = tunnel.get_sink();
        // Fill both the underlying ring and the MPSC queue without draining.
        assert!(
            timeout(Duration::from_millis(10), async {
                loop {
                    sender
                        .send(ZCPacket::new_with_payload(b"queued business"))
                        .await
                        .unwrap();
                }
            })
            .await
            .is_err()
        );

        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let pinger = PeerConnPinger::new(
            1,
            2,
            sender,
            ctrl_sender.clone(),
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );
        let probe = pinger.do_pingpong_once(&mut receiver, 1, None);
        tokio::pin!(probe);
        assert!(
            timeout(Duration::from_millis(50), &mut probe)
                .await
                .is_err()
        );
        let reply = tokio::spawn(async move {
            while let Some(Ok(packet)) = stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    ctrl_sender.send(packet).unwrap();
                    return;
                }
            }
            panic!("queued Ping was not delivered");
        });
        let PingResponse::Pong(rtt) = timeout(Duration::from_secs(1), probe)
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected a measured Pong");
        };
        assert!(rtt >= 50_000, "send queue wait was excluded: {rtt} us");
        reply.await.unwrap();
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn one_second_limit_disables_ping_backoff() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(1),
        );

        let started_at = tokio::time::Instant::now();
        for second in 0..100 {
            controller.tick().await;
            assert_eq!(started_at.elapsed(), Duration::from_secs(second));
            assert!(controller.should_send_ping());
            assert!(!controller.should_send_ping());
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn ping_backoff_respects_non_power_of_two_limit() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(3),
        );

        for tick in 1..=100 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), tick == 1 || tick % 3 == 0);
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn default_limit_preserves_backoff_and_loss_retries() {
        let loss_counter = Arc::new(AtomicU32::new(0));
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            loss_counter.clone(),
            Duration::from_secs(32),
        );

        for second in 1..=14 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), matches!(second, 1 | 3 | 7));
        }

        loss_counter.store(1, Ordering::Relaxed);
        for _ in 0..3 {
            controller.tick().await;
            assert!(controller.should_send_ping());
        }
    }

    /// Quantitative cadence comparison over 100 paused one-second
    /// ticks: quality fast-ping caps the interval at 1 s (100 sends),
    /// while legacy adaptive backoff sends at most every backend
    /// step (1, 3, 7, then 8-32 s spacing; at most 14 sends even if
    /// the random backoff skip fires on every eligible send).
    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn quality_fast_ping_cadence_vs_legacy_backoff_counts() {
        let new_controller = || {
            PingIntervalController::new(
                Arc::new(Throughput::new()),
                Arc::new(AtomicU32::new(0)),
                Duration::from_secs(32),
            )
        };

        let mut legacy = new_controller();
        let mut legacy_sends = 0u32;
        for _ in 0..100 {
            legacy.tick().await;
            if legacy.should_send_ping() {
                legacy_sends += 1;
            }
        }

        // Mirrors the pingpong loop: while `fast_ping` is set, the
        // controller interval is capped at one second each tick.
        let mut fast = new_controller();
        let mut fast_sends = 0u32;
        for _ in 0..100 {
            fast.tick().await;
            fast.max_interval = Duration::from_secs(1);
            if fast.should_send_ping() {
                fast_sends += 1;
            }
        }

        assert_eq!(fast_sends, 100, "fast ping sends every tick");
        assert!(
            (1..=14).contains(&legacy_sends),
            "legacy adaptive sends within deterministic bounds: {legacy_sends}"
        );
        assert!(
            fast_sends >= 5 * legacy_sends,
            "fast cadence {fast_sends} vs legacy {legacy_sends} per 100 ticks"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ingress_traffic_does_not_mask_failed_round_trips() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let throughput = Arc::new(Throughput::new());
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(ArcSwapOption::empty()),
            throughput.clone(),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );

        let ingress = tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_millis(100)).await;
                throughput.record_rx_bytes(1);
            }
        });

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        ingress.abort();

        assert!(
            result.is_ok(),
            "unrelated ingress traffic kept a failed round-trip alive"
        );
    }

    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 2)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn echoed_business_traffic_keeps_connection_alive_when_pongs_are_lost() {
        let local_liveness = PeerConnLiveness::new();
        let remote_liveness = PeerConnLiveness::new();
        local_liveness.set_enabled(true);
        remote_liveness.set_enabled(true);

        let (local_transport, remote_transport) = create_ring_tunnel_pair();
        let local_transport = TunnelWithFilter::new(local_transport, local_liveness.clone());
        let mut local_tunnel = MpscTunnel::new(local_transport, None);
        let mut local_stream = local_tunnel.get_stream();
        let local_reader =
            tokio::spawn(async move { while local_stream.next().await.is_some() {} });

        let remote_transport = TunnelWithFilter::new(remote_transport, remote_liveness);
        let (mut remote_stream, mut remote_sink) = remote_transport.split();
        let remote = tokio::spawn(async move {
            while let Some(Ok(_packet)) = remote_stream.next().await {
                let mut reply = ZCPacket::new_with_payload(b"business traffic");
                reply.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
                remote_sink.send(reply).await.unwrap();
            }
        });

        let (ctrl_sender, _) = broadcast::channel(16);
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            local_tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            local_liveness,
            Duration::from_secs(32),
        );

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        remote.abort();
        local_reader.abort();

        assert!(
            result.is_err(),
            "matching business-packet echoes did not keep the connection alive"
        );
    }

    #[tokio::test]
    async fn quality_probe_outcomes_echo_and_consecutive_failures() {
        use crate::peers::quality::LinkSample;

        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let quality_sample = Arc::new(ArcSwapOption::empty());
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            quality_sample.clone(),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );
        let loss_window = WindowLatency::new(100);
        let loss_counter = AtomicU32::new(0);
        let published = |pinger: &mut PeerConnPinger,
                         ret: &Result<PingResponse, Error>,
                         loss_window: &WindowLatency,
                         loss_counter: &AtomicU32| {
            pinger.record_probe_result(ret, loss_window, loss_counter);
            quality_sample.load_full().map(|sample| *sample)
        };

        // A matching Pong establishes the RTT; loss stays unknown in warm-up.
        assert_eq!(
            published(
                &mut pinger,
                &Ok(PingResponse::Pong(10_000)),
                &loss_window,
                &loss_counter
            ),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: None,
            })
        );

        // Liveness echoes advance the attempt count without updating RTT:
        // after 19 further echoes the 20th attempt makes zero loss measured.
        for _ in 0..19 {
            published(
                &mut pinger,
                &Ok(PingResponse::LivenessEcho),
                &loss_window,
                &loss_counter,
            );
        }
        assert_eq!(
            quality_sample.load_full().map(|sample| *sample),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: Some(0),
            })
        );

        // Five consecutive failures still drive the closure counter (the
        // pingpong loop breaks on it, as the integration tests above prove)
        // and are published as 5 failures in 25 attempts.
        let failure = Err(Error::WaitRespError("timeout".to_owned()));
        for _ in 0..5 {
            published(&mut pinger, &failure, &loss_window, &loss_counter);
        }
        assert_eq!(loss_counter.load(Ordering::Relaxed), 5);
        assert_eq!(
            quality_sample.load_full().map(|sample| *sample),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: Some(2000),
            })
        );
    }

    struct FakeTcpStats {
        counters: std::sync::Mutex<Option<crate::socket::tcp::TcpRetransmitCounters>>,
    }

    impl FakeTcpStats {
        fn set(&self, counters: Option<crate::socket::tcp::TcpRetransmitCounters>) {
            *self.counters.lock().unwrap() = counters;
        }
    }

    impl crate::socket::tcp::TcpRetransmitStats for FakeTcpStats {
        fn counters(&self) -> Option<crate::socket::tcp::TcpRetransmitCounters> {
            *self.counters.lock().unwrap()
        }
    }

    #[tokio::test]
    async fn quality_tcp_retransmit_loss_combines_with_probe_loss() {
        use crate::socket::tcp::TcpRetransmitCounters;

        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let quality_sample = Arc::new(ArcSwapOption::empty());
        let fake = Arc::new(FakeTcpStats {
            counters: std::sync::Mutex::new(Some(TcpRetransmitCounters {
                retransmitted_segments: 0,
                sent_segments: 0,
            })),
        });
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            quality_sample.clone(),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        )
        .with_tcp_retransmit_stats(Some(fake.clone()));
        let loss_window = WindowLatency::new(100);
        let loss_counter = AtomicU32::new(0);
        let sample = || quality_sample.load_full().map(|sample| *sample);

        // Baseline counters; one attempt leaves probe loss unknown and no
        // transport delta has accumulated yet.
        pinger.record_probe_result(&Ok(PingResponse::Pong(10_000)), &loss_window, &loss_counter);
        assert_eq!(
            sample(),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: None,
            })
        );

        // Ten one-percent outgoing deltas convert to 19% round-trip loss
        // before the 20-attempt probe-loss warm-up completes.
        for tick in 1..=10u32 {
            fake.set(Some(TcpRetransmitCounters {
                retransmitted_segments: u64::from(tick),
                sent_segments: u64::from(tick * 10),
            }));
            pinger.record_probe_result(
                &Ok(PingResponse::LivenessEcho),
                &loss_window,
                &loss_counter,
            );
        }
        assert_eq!(sample().unwrap().loss_bps, Some(1900));

        // Five probe failures in 25 attempts are 2000 bps, which dominates
        // the transport estimate.
        for _ in 0..5 {
            pinger.record_probe_result(
                &Err(Error::WaitRespError("timeout".to_owned())),
                &loss_window,
                &loss_counter,
            );
        }
        for _ in 0..9 {
            pinger.record_probe_result(
                &Ok(PingResponse::LivenessEcho),
                &loss_window,
                &loss_counter,
            );
        }
        assert_eq!(sample().unwrap().loss_bps, Some(2000));

        // A temporarily unavailable counter read does not clear the sample:
        // the probe denominator grows to 26 attempts (1923 bps), while the
        // retained transport window stays available for the next read.
        fake.set(None);
        pinger.record_probe_result(&Ok(PingResponse::LivenessEcho), &loss_window, &loss_counter);
        assert_eq!(sample().unwrap().loss_bps, Some(1923));
    }

    #[tokio::test]
    async fn stall_threshold_scales_with_normal_rtt() {
        let make_pinger = || async {
            let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
            let tunnel = MpscTunnel::new(local_tunnel, None);
            let (ctrl_sender, _) = broadcast::channel(16);
            let stall_epoch = Arc::new(AtomicU64::new(0));
            let mut pinger = PeerConnPinger::new(
                1,
                2,
                tunnel.get_sink(),
                ctrl_sender,
                Arc::new(WindowLatency::new(15)),
                Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
                Arc::new(AtomicU32::new(0)),
                Arc::new(ArcSwapOption::empty()),
                Arc::new(Throughput::new()),
                Arc::new(NoopPeerContext::default()),
                "test".to_owned(),
                PeerConnLiveness::new(),
                Duration::from_secs(32),
            )
            .with_stall_epoch(Some(stall_epoch.clone()));
            let loss_window = WindowLatency::new(100);
            let loss_counter = AtomicU32::new(0);
            for _ in 0..15 {
                pinger.record_probe_result(
                    &Ok(PingResponse::Pong(150_000)),
                    &loss_window,
                    &loss_counter,
                );
            }
            assert_eq!(stall_epoch.load(Ordering::Relaxed), 0);
            (pinger, stall_epoch, loss_window, loss_counter)
        };

        // On a 150 ms path, a single lost packet's ~500 ms retransmit is not
        // a stall: the threshold is several times the usual round trip.
        let (mut pinger, stall_epoch, loss_window, loss_counter) = make_pinger().await;
        pinger.record_probe_result(
            &Ok(PingResponse::Pong(500_000)),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 0);
        pinger.record_probe_result(
            &Ok(PingResponse::Pong(2_000_000)),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 1);

        // A real timeout still counts as a stall on a long path.
        let (mut pinger, stall_epoch, loss_window, loss_counter) = make_pinger().await;
        pinger.record_probe_result(
            &Err(Error::WaitRespError("timeout".to_owned())),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn reliable_probe_stall_notifies_immediate_recheck() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let stall_epoch = Arc::new(AtomicU64::new(0));
        let stall_notify = Arc::new(tokio::sync::Notify::new());
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        )
        .with_stall_epoch(Some(stall_epoch))
        .with_stall_notify(Some(stall_notify.clone()));
        let loss_window = WindowLatency::new(100);
        let loss_counter = AtomicU32::new(0);

        pinger.record_probe_result(&Ok(PingResponse::Pong(10_000)), &loss_window, &loss_counter);
        assert!(
            timeout(Duration::from_millis(10), stall_notify.notified())
                .await
                .is_err()
        );

        pinger.record_probe_result(
            &Err(Error::WaitRespError("timeout".to_owned())),
            &loss_window,
            &loss_counter,
        );
        assert!(
            timeout(Duration::from_millis(50), stall_notify.notified())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn reliable_probe_stall_tracks_worst_rtt_evidence_until_prompt_pong() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let stall_epoch = Arc::new(AtomicU64::new(0));
        let stall_evidence = Arc::new(AtomicU32::new(0));
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        )
        .with_stall_epoch(Some(stall_epoch.clone()))
        .with_stall_evidence(Some(stall_evidence.clone()));
        let loss_window = WindowLatency::new(100);
        let loss_counter = AtomicU32::new(0);

        // Baseline: 15 pongs at 150 ms put the stall threshold at 750 ms.
        for _ in 0..15 {
            pinger.record_probe_result(
                &Ok(PingResponse::Pong(150_000)),
                &loss_window,
                &loss_counter,
            );
        }
        assert_eq!(stall_evidence.load(Ordering::Relaxed), 0);

        // A 3.5 s pong stalls and evidences its own round trip.
        pinger.record_probe_result(
            &Ok(PingResponse::Pong(3_500_000)),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 1);
        assert_eq!(stall_evidence.load(Ordering::Relaxed), 3_500_000);

        // A timed-out probe also stalls; the evidence keeps the worst RTT.
        pinger.record_probe_result(
            &Err(Error::WaitRespError("timeout".to_owned())),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 2);
        assert_eq!(stall_evidence.load(Ordering::Relaxed), 3_500_000);

        // A prompt pong proves the stall is over and clears the evidence.
        pinger.record_probe_result(
            &Ok(PingResponse::Pong(150_000)),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 2);
        assert_eq!(stall_evidence.load(Ordering::Relaxed), 0);

        // With no worse evidence, a timeout evidences the response wait.
        pinger.record_probe_result(
            &Err(Error::WaitRespError("timeout".to_owned())),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 3);
        assert_eq!(stall_evidence.load(Ordering::Relaxed), 2_000_000);

        // A liveness echo proves reachability only: no stall, no clear.
        pinger.record_probe_result(&Ok(PingResponse::LivenessEcho), &loss_window, &loss_counter);
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 3);
        assert_eq!(stall_evidence.load(Ordering::Relaxed), 2_000_000);

        pinger.record_probe_result(
            &Ok(PingResponse::Pong(150_000)),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_evidence.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn reliable_probe_stalls_increment_stall_epoch_directly() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let stall_epoch = Arc::new(AtomicU64::new(0));
        let mut pinger = PeerConnPinger::new(
            1,
            2,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(WindowLatency::new(QUALITY_RTT_WINDOW_SIZE)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        )
        .with_stall_epoch(Some(stall_epoch.clone()));
        let loss_window = WindowLatency::new(100);
        let loss_counter = AtomicU32::new(0);

        pinger.record_probe_result(&Ok(PingResponse::Pong(10_000)), &loss_window, &loss_counter);
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 0);

        pinger.record_probe_result(
            &Err(Error::WaitRespError("timeout".to_owned())),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 1);

        pinger.record_probe_result(&Ok(PingResponse::LivenessEcho), &loss_window, &loss_counter);
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 1);

        pinger.record_probe_result(
            &Ok(PingResponse::Pong(499_999)),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 1);

        // The previous slow probe raises the usual RTT baseline, so the
        // next stall threshold is correspondingly higher.
        pinger.record_probe_result(
            &Ok(PingResponse::Pong(1_300_000)),
            &loss_window,
            &loss_counter,
        );
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 2);

        pinger.record_probe_result(&Ok(PingResponse::Pong(10_000)), &loss_window, &loss_counter);
        assert_eq!(stall_epoch.load(Ordering::Relaxed), 2);
    }
}
