//! Live in-memory mesh proofs for quality-aware routing (Task 9).
//!
//! Every scenario builds real portable `PeerManagerCore`s joined by
//! ring tunnels, injects probe observations at the measurement
//! boundary (`Peer::inject_quality_sample_for_test`, frozen against
//! the live ping task), publishes them through the real peer-center
//! report handler, fetches them back through the real fetch handler,
//! and then asserts on packets that actually traverse (or skip) the
//! relay peer. No next hop is ever stubbed: the weighted route table,
//! the secure relay handshake and the delivered payload all come from
//! the production paths.
//!
//! Convergence waits poll observable state (OSPF route lookup, host
//! delivery, the fetched digest) with a deadline instead of sleeping
//! fixed durations; report/fetch application takes an explicit
//! instant so stale-map recovery is exercised without waiting 180 s.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use x25519_dalek::{PublicKey, StaticSecret};

use super::tests::portable_runtime_config;
use super::*;
use crate::tunnel::{SinkItem, StreamItem};
use crate::{
    config::IpPrefix,
    host::packet::{HostPacketReceiver, host_packet_channel},
    packet::PacketType,
    peers::{
        peer_center::{
            instance::{PeerCenterInstance, PeerCenterPeerManagerTrait},
            server::PeerCenterServer,
        },
        route::{NextHopPolicy, Route},
    },
    proto::{
        common::{RouteQualityFallbackReason, RouteQualityPolicy, SecureModeConfig},
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, PeerCenterRpc, ReportPeersRequest,
        },
        rpc_types::controller::BaseController,
    },
    tunnel::{
        Tunnel,
        filter::{TunnelFilter, TunnelWithFilter},
        ring::create_ring_tunnel_pair,
    },
};

#[derive(Clone, Copy)]
struct PeerSpec {
    seed: u8,
    ip: Ipv4Addr,
    quality_first: bool,
    quality_loss_weight: u32,
    quality_hop_penalty: u32,
    latency_first: bool,
    p2p_only: bool,
    avoid_relay_data: bool,
    no_relay_kcp: bool,
}

fn spec(seed: u8, ip: Ipv4Addr) -> PeerSpec {
    PeerSpec {
        seed,
        ip,
        quality_first: true,
        quality_loss_weight: 2,
        quality_hop_penalty: 5,
        latency_first: false,
        p2p_only: false,
        avoid_relay_data: false,
        no_relay_kcp: false,
    }
}

/// One packet observed in transit at a relay: header facts only, the
/// payload stays opaque end-to-end encrypted across the relay hop.
#[derive(Clone, Debug)]
struct ObservedTransit {
    packet_type: u8,
    from_peer_id: PeerId,
    to_peer_id: PeerId,
    latency_first: bool,
}

/// Tunnel-layer capture: forwarded packets bypass the peer packet
/// pipelines, so transit at a relay is only observable on the
/// tunnels themselves. Recording at this layer keeps the payload
/// opaque (end-to-end encrypted) while exposing the header facts.
struct TransitCapture {
    observed: Arc<Mutex<Vec<ObservedTransit>>>,
}

impl TransitCapture {
    fn record(&self, packet: &ZCPacket) {
        if let Some(header) = packet.peer_manager_header() {
            self.observed.lock().unwrap().push(ObservedTransit {
                packet_type: header.packet_type,
                from_peer_id: header.from_peer_id.get(),
                to_peer_id: header.to_peer_id.get(),
                latency_first: header.is_latency_first(),
            });
        }
    }
}

impl TunnelFilter for TransitCapture {
    type FilterOutput = ();

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        self.record(&data);
        Some(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        if let Ok(packet) = &data {
            self.record(packet);
        }
        Some(data)
    }

    fn filter_output(&self) {}
}

struct MeshPeer {
    core: Arc<PeerManagerCore>,
    peer_center: Arc<PeerCenterInstance>,
    transit: Arc<Mutex<Vec<ObservedTransit>>>,
}

struct Mesh {
    network_name: String,
    peers: Vec<MeshPeer>,
    receivers: Vec<HostPacketReceiver>,
    ips: Vec<Ipv4Addr>,
    server: PeerCenterServer,
}

impl Mesh {
    fn peer_id(&self, idx: usize) -> PeerId {
        self.peers[idx].core.my_peer_id()
    }

    fn center_id(&self) -> PeerId {
        self.peers
            .iter()
            .map(|peer| peer.core.my_peer_id())
            .min()
            .unwrap()
    }

    async fn stop(&self) {
        for peer in &self.peers {
            peer.core.clear_resources().await;
        }
    }
}

fn secure_mode(seed: u8) -> SecureModeConfig {
    let private = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&private);
    SecureModeConfig {
        enabled: true,
        local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
        local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
    }
}

async fn build_mesh(network_name: &str, specs: &[PeerSpec], edges: &[(usize, usize)]) -> Mesh {
    let mut peers = Vec::new();
    let mut receivers = Vec::new();
    for peer_spec in specs {
        let mut runtime = portable_runtime_config(network_name);
        runtime.core.routes.ipv4 = Some(IpPrefix::new(peer_spec.ip.into(), 24).unwrap());
        runtime.secure_mode = Some(secure_mode(peer_spec.seed));
        runtime.feature_flags.avoid_relay_data = peer_spec.avoid_relay_data;
        runtime.feature_flags.kcp_input = true;
        runtime.feature_flags.quic_input = true;
        runtime.feature_flags.no_relay_kcp = peer_spec.no_relay_kcp;

        let mut config = PortablePeerManagerConfig::new(runtime);
        // Explicit valid quality triple on the snapshot (never the
        // protobuf-zero defaults) for every mesh peer.
        config.snapshot.flags.quality_first = peer_spec.quality_first;
        config.snapshot.flags.quality_loss_weight = peer_spec.quality_loss_weight;
        config.snapshot.flags.quality_hop_penalty = peer_spec.quality_hop_penalty;
        config.snapshot.flags.latency_first = peer_spec.latency_first;
        config.snapshot.flags.p2p_only = peer_spec.p2p_only;
        config.foreign_context_default_flags.quality_loss_weight = 2;
        config.foreign_context_default_flags.quality_hop_penalty = 5;

        let (sender, receiver) = host_packet_channel();
        let core = Arc::new(
            PeerManagerCore::new_portable_for_test(config, sender)
                .expect("portable mesh peer must build"),
        );
        core.run().await.unwrap();

        let peer_center = Arc::new(PeerCenterInstance::new(
            core.clone() as Arc<dyn PeerCenterPeerManagerTrait>
        ));
        core.get_route()
            .set_route_cost_fn(peer_center.get_cost_calculator())
            .await;

        let transit = Arc::new(Mutex::new(Vec::new()));

        peers.push(MeshPeer {
            core,
            peer_center,
            transit,
        });
        receivers.push(receiver);
    }

    for &(a, b) in edges {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let client_tunnel: Box<dyn Tunnel> = Box::new(TunnelWithFilter::new(
            client_tunnel,
            TransitCapture {
                observed: peers[a].transit.clone(),
            },
        ));
        let server_tunnel: Box<dyn Tunnel> = Box::new(TunnelWithFilter::new(
            server_tunnel,
            TransitCapture {
                observed: peers[b].transit.clone(),
            },
        ));
        let (client_result, server_result) = tokio::join!(
            peers[a].core.add_client_tunnel(client_tunnel),
            peers[b].core.add_tunnel_as_server(server_tunnel),
        );
        client_result.unwrap();
        server_result.unwrap();
    }

    let mesh = Mesh {
        network_name: network_name.to_owned(),
        peers,
        receivers,
        ips: specs.iter().map(|peer_spec| peer_spec.ip).collect(),
        server: PeerCenterServer::new(),
    };

    // Bounded wait on observable OSPF state: every peer must resolve
    // every other peer's virtual IP before any injection is reported.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let converged = {
                let mut ok = true;
                for (i, peer) in mesh.peers.iter().enumerate() {
                    for (j, ip) in mesh.ips.iter().enumerate() {
                        if i == j {
                            continue;
                        }
                        if peer.core.get_msg_dst_peer(&IpAddr::V4(*ip)).await.0
                            != vec![mesh.peer_id(j)]
                        {
                            ok = false;
                        }
                    }
                }
                ok
            };
            if converged {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("mesh OSPF routes must converge before injection");

    mesh
}

/// Inject one directed probe observation at the measurement boundary
/// of `src`'s connection to the peer at `dst_idx`.
fn inject_edge(mesh: &Mesh, src_idx: usize, dst_idx: usize, rtt_ms: u64, loss_bps: Option<u32>) {
    let dst_id = mesh.peer_id(dst_idx);
    let peer_map = mesh.peers[src_idx].core.get_peer_map();
    let peer = peer_map
        .get_peer_by_id(dst_id)
        .unwrap_or_else(|| panic!("peer {src_idx} must be connected to {dst_idx}"));
    peer.inject_quality_sample_for_test(rtt_ms * 1000, loss_bps);
}

fn inject_symmetric(mesh: &Mesh, a_idx: usize, b_idx: usize, rtt_ms: u64, loss_bps: Option<u32>) {
    inject_edge(mesh, a_idx, b_idx, rtt_ms, loss_bps);
    inject_edge(mesh, b_idx, a_idx, rtt_ms, loss_bps);
}

/// Report every included peer's real `list_peers` row through the
/// peer-center server handler, fetch the full map back through the
/// fetch handler, and apply it to every mesh peer's snapshot (the
/// slow periodic jobs are driven explicitly here instead).
async fn publish_fetch_apply(
    mesh: &Mesh,
    server: &PeerCenterServer,
    excluded: &[usize],
) -> GetGlobalPeerMapResponse {
    publish_fetch_apply_at(mesh, server, excluded, Instant::now()).await
}

/// Like `publish_fetch_apply`, but only applies the fetched map to
/// each peer's snapshot. Rebuilds must then happen through the
/// production automatic trigger: the already-installed cost
/// calculator reports `need_update`, the OSPF update routine bumps
/// the route version and rebuilds the weighted table.
async fn publish_fetch_apply_auto(
    mesh: &Mesh,
    server: &PeerCenterServer,
    excluded: &[usize],
) -> GetGlobalPeerMapResponse {
    publish_fetch_apply_impl(mesh, server, excluded, Instant::now(), false).await
}

async fn publish_fetch_apply_at(
    mesh: &Mesh,
    server: &PeerCenterServer,
    excluded: &[usize],
    now: Instant,
) -> GetGlobalPeerMapResponse {
    publish_fetch_apply_impl(mesh, server, excluded, now, true).await
}

async fn publish_fetch_apply_impl(
    mesh: &Mesh,
    server: &PeerCenterServer,
    excluded: &[usize],
    now: Instant,
    reinstall_calculator: bool,
) -> GetGlobalPeerMapResponse {
    for (idx, peer) in mesh.peers.iter().enumerate() {
        if excluded.contains(&idx) {
            continue;
        }
        let row = peer.core.list_peers().await;
        server
            .report_peers(
                BaseController::default(),
                ReportPeersRequest {
                    my_peer_id: peer.core.my_peer_id(),
                    peer_infos: Some(row),
                },
            )
            .await
            .unwrap();
    }
    let resp = server
        .get_global_peer_map(
            BaseController::default(),
            GetGlobalPeerMapRequest { digest: 0 },
        )
        .await
        .unwrap();
    assert!(resp.digest.is_some_and(|digest| digest != 0));
    if reinstall_calculator {
        apply_map_and_rebuild(mesh, &resp, now).await;
    } else {
        apply_map(mesh, &resp, now);
    }
    resp
}

fn apply_map(mesh: &Mesh, resp: &GetGlobalPeerMapResponse, now: Instant) {
    let center = mesh.center_id();
    for peer in &mesh.peers {
        assert!(
            peer.peer_center
                .apply_global_map_for_test(center, resp, now),
            "map response must be accepted from the current center"
        );
    }
}

/// Apply a fetched map and drive the same cost-calculator wiring the
/// instance installs at startup, which rebuilds the weighted table
/// from the freshly frozen snapshot synchronously. The periodic
/// need-update loop would eventually do this, but polling for it
/// made the mesh tests timing-sensitive.
async fn apply_map_and_rebuild(mesh: &Mesh, resp: &GetGlobalPeerMapResponse, now: Instant) {
    apply_map(mesh, resp, now);
    for peer in &mesh.peers {
        peer.core
            .get_route()
            .set_route_cost_fn(peer.peer_center.get_cost_calculator())
            .await;
    }
}

async fn wait_weighted_next_hop(
    mesh: &Mesh,
    src_idx: usize,
    dst_idx: usize,
    expected_idx: usize,
    what: &str,
) {
    let dst_id = mesh.peer_id(dst_idx);
    let expected_id = mesh.peer_id(expected_idx);
    let route = mesh.peers[src_idx].core.get_route();
    let mut last = None;
    let converged = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            last = route
                .get_next_hop_with_policy(dst_id, NextHopPolicy::LeastCost)
                .await;
            if last == Some(expected_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        converged.is_ok(),
        "{what}: weighted next hop to {dst_id} stayed {last:?}, expected {expected_id}"
    );
}

/// Waits for a weighted next-hop transition through the automatic
/// production path only: the already-installed calculator reports
/// `need_update` and the update routine rebuilds on its own. No
/// controlled trigger is involved; repeated runs have shown the
/// natural routine converges well within the deadline. Returns the
/// elapsed transition time for quantitative comparison.
async fn wait_next_hop_auto(
    mesh: &Mesh,
    src_idx: usize,
    dst_idx: usize,
    expected_idx: usize,
    what: &str,
) -> Duration {
    let dst_id = mesh.peer_id(dst_idx);
    let expected_id = mesh.peer_id(expected_idx);
    let route = mesh.peers[src_idx].core.get_route();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(20);
    loop {
        let current = route
            .get_next_hop_with_policy(dst_id, NextHopPolicy::LeastCost)
            .await;
        if current == Some(expected_id) {
            let elapsed = start.elapsed();
            eprintln!("AUTO-TRANSITION {what}: {}ms", elapsed.as_millis());
            return elapsed;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: weighted next hop to {dst_id} stayed {current:?}, expected {expected_id}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_route_quality(
    mesh: &Mesh,
    src_idx: usize,
    dst_idx: usize,
    policy: RouteQualityPolicy,
    score: Option<u64>,
    what: &str,
) {
    let mut last = None;
    let converged = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            last = route_quality(mesh, src_idx, dst_idx).await;
            if last
                .as_ref()
                .is_some_and(|quality| quality.policy == policy as i32 && quality.score == score)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        converged.is_ok(),
        "{what}: route quality stayed {last:?}, expected policy {policy:?} score {score:?}"
    );
}

async fn route_quality(
    mesh: &Mesh,
    src_idx: usize,
    dst_idx: usize,
) -> Option<crate::proto::common::RouteQuality> {
    let dst_id = mesh.peer_id(dst_idx);
    mesh.peers[src_idx]
        .core
        .get_route()
        .list_routes()
        .await
        .into_iter()
        .find(|route| route.peer_id == dst_id)
        .and_then(|route| route.route_quality)
}

fn clear_transits(mesh: &Mesh) {
    for peer in &mesh.peers {
        peer.transit.lock().unwrap().clear();
    }
}

/// Transit packets between the two endpoints observed at `idx`,
/// restricted to the data/relay-handshake plane.
fn transits_between(mesh: &Mesh, idx: usize, a_idx: usize, b_idx: usize) -> Vec<ObservedTransit> {
    let a_id = mesh.peer_id(a_idx);
    let b_id = mesh.peer_id(b_idx);
    mesh.peers[idx]
        .transit
        .lock()
        .unwrap()
        .iter()
        .filter(|observed| {
            (observed.from_peer_id == a_id && observed.to_peer_id == b_id)
                || (observed.from_peer_id == b_id && observed.to_peer_id == a_id)
        })
        .filter(|observed| {
            observed.packet_type == PacketType::Data as u8
                || observed.packet_type == PacketType::RelayHandshake as u8
                || observed.packet_type == PacketType::RelayHandshakeAck as u8
        })
        .cloned()
        .collect()
}

fn build_ip_packet(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, marker: &str) -> Vec<u8> {
    let mut payload = vec![0u8; 20];
    payload[0] = 0x45;
    payload[2..4].copy_from_slice(&((20 + marker.len()) as u16).to_be_bytes());
    payload[8] = 64;
    payload[9] = 253; // Experimental protocol: no transport header.
    payload[12..16].copy_from_slice(&src_ip.octets());
    payload[16..20].copy_from_slice(&dst_ip.octets());
    let mut checksum: u32 = payload[..20]
        .chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    while checksum >> 16 != 0 {
        checksum = (checksum & 0xffff) + (checksum >> 16);
    }
    payload[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
    payload.extend_from_slice(marker.as_bytes());
    payload
}

fn contains_marker(payload: &[u8], marker: &str) -> bool {
    payload
        .windows(marker.len())
        .any(|window| window == marker.as_bytes())
}

/// Send one unique IP payload from `src` to `dst`, retrying the send
/// (the first relayed packet may be buffered behind the relay
/// handshake) until the destination's host receiver delivers it.
/// Retries carry the same marker, so delivery proves this send.
async fn send_delivered(mesh: &mut Mesh, src_idx: usize, dst_idx: usize, marker: &str) {
    let payload = build_ip_packet(mesh.ips[src_idx], mesh.ips[dst_idx], marker);
    let dst_ip = IpAddr::V4(mesh.ips[dst_idx]);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        mesh.peers[src_idx]
            .core
            .send_msg_by_ip(ZCPacket::new_with_payload(&payload), dst_ip, false)
            .await
            .unwrap();
        let recv_deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < recv_deadline && Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(50), mesh.receivers[dst_idx].recv())
                .await
            {
                Ok(Some(packet)) if contains_marker(packet.payload(), marker) => return,
                Ok(Some(_)) => {}
                Ok(None) => panic!("host receiver closed before delivery of {marker}"),
                Err(_) => {}
            }
        }
        assert!(
            Instant::now() < deadline,
            "packet {marker} was not delivered from {src_idx} to {dst_idx}"
        );
    }
}

/// Drop the stored end-to-end session between the two endpoints so
/// the next relayed packet performs a fresh relay handshake (the
/// direct tunnel's own session lives in its tunnel filter and is
/// unaffected). Used to make the weighted handshake observable in
/// transit at the relay.
fn evict_end_to_end_session(mesh: &Mesh, a_idx: usize, b_idx: usize) {
    use crate::peers::conn::peer_session::SessionKey;
    for (idx, other_idx) in [(a_idx, b_idx), (b_idx, a_idx)] {
        let key = SessionKey::new(mesh.network_name.clone(), mesh.peer_id(other_idx));
        mesh.peers[idx].core.get_peer_session_store().remove(&key);
    }
}

async fn close_direct_conn(mesh: &Mesh, src_idx: usize, dst_idx: usize) {
    let dst_id = mesh.peer_id(dst_idx);
    let core = &mesh.peers[src_idx].core;
    let conns = core
        .get_peer_map()
        .list_peer_conns(dst_id)
        .await
        .expect("peer must have a direct connection to close");
    for conn in conns {
        let conn_id: crate::peers::conn::peer_conn::PeerConnId =
            conn.conn_id.parse().expect("conn id is a uuid");
        core.close_peer_conn(dst_id, &conn_id).await.unwrap();
    }
}

fn triangle_specs(quality_first: bool) -> [PeerSpec; 3] {
    let mut a = spec(11, Ipv4Addr::new(10, 77, 0, 1));
    a.quality_first = quality_first;
    let mut b = spec(22, Ipv4Addr::new(10, 77, 0, 2));
    b.quality_first = quality_first;
    let mut c = spec(33, Ipv4Addr::new(10, 77, 0, 3));
    c.quality_first = quality_first;
    [a, b, c]
}

#[tokio::test]
async fn quality_delivery_triangle() {
    // RED/control: with quality_first=false this same sequence must
    // stay on the direct edge at the lossy step below, failing the
    // relay assertions with a delivered-but-direct packet.
    let quality_first = true;
    let mut triangle = triangle_specs(quality_first);
    triangle[1].no_relay_kcp = true;
    let mut mesh = build_mesh("quality-triangle", &triangle, &[(0, 1), (0, 2), (1, 2)]).await;
    // A=0, B=1 (relay), C=2.
    inject_symmetric(&mesh, 0, 2, 10, Some(0));
    inject_symmetric(&mesh, 0, 1, 20, Some(0));
    inject_symmetric(&mesh, 1, 2, 20, Some(0));

    let clean = publish_fetch_apply(&mesh, &mesh.server.clone(), &[]).await;
    wait_weighted_next_hop(&mesh, 0, 2, 2, "clean triangle").await;
    wait_route_quality(
        &mesh,
        0,
        2,
        RouteQualityPolicy::Quality,
        Some(15),
        "clean triangle",
    )
    .await;
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.policy, RouteQualityPolicy::Quality as i32);
    assert_eq!(quality.score, Some(15));

    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "triangle-clean-payload").await;
    assert!(
        transits_between(&mesh, 1, 0, 2).is_empty(),
        "clean traffic must not transit the relay"
    );

    // 10% probe loss on the 10 ms direct edge: direct scores 215,
    // the clean relay scores 50, so traffic must move to B.
    inject_symmetric(&mesh, 0, 2, 10, Some(1000));
    let lossy = publish_fetch_apply(&mesh, &mesh.server.clone(), &[]).await;
    assert_ne!(
        lossy.digest, clean.digest,
        "loss change must move the digest"
    );
    wait_weighted_next_hop(&mesh, 0, 2, 1, "lossy triangle").await;
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.score, Some(50));
    // Wrapped-proxy permission checks follow the weighted next hop:
    // B forbids relayed KCP but allows relayed QUIC, so the checks
    // for C must disagree even though C itself allows both.
    assert!(
        !mesh.peers[0]
            .core
            .check_allow_kcp_to_dst(&IpAddr::V4(mesh.ips[2]))
            .await,
        "wrapped kcp must be denied at the weighted next hop"
    );
    assert!(
        mesh.peers[0]
            .core
            .check_allow_quic_to_dst(&IpAddr::V4(mesh.ips[2]))
            .await,
        "wrapped quic must be allowed at the weighted next hop"
    );
    // The least-hop table still names the direct peer.
    assert_eq!(
        mesh.peers[0]
            .core
            .get_route()
            .get_next_hop(mesh.peer_id(2))
            .await,
        Some(mesh.peer_id(2))
    );

    wait_weighted_next_hop(&mesh, 2, 0, 1, "lossy triangle reverse").await;
    evict_end_to_end_session(&mesh, 0, 2);
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "triangle-lossy-payload").await;
    let transit = transits_between(&mesh, 1, 0, 2);
    assert!(
        transit
            .iter()
            .any(|observed| observed.packet_type == PacketType::Data as u8),
        "lossy traffic must transit the relay as data: {transit:?}"
    );
    assert!(
        transit.iter().any(|observed| {
            observed.packet_type == PacketType::RelayHandshake as u8 && observed.latency_first
        }),
        "weighted relay handshake must transit with the latency-first bit: {transit:?}"
    );

    // Stale map: applying the same response 181 s in the past forces
    // latency-first fallback (direct 10 ms wins); a fresh apply
    // restores quality routing through the relay.
    apply_map_and_rebuild(&mesh, &lossy, Instant::now() - Duration::from_secs(181)).await;
    wait_weighted_next_hop(&mesh, 0, 2, 2, "stale triangle").await;
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.policy, RouteQualityPolicy::LatencyFirst as i32);
    assert_eq!(
        quality.fallback_reason,
        RouteQualityFallbackReason::StaleMap as i32
    );
    apply_map_and_rebuild(&mesh, &lossy, Instant::now()).await;
    wait_weighted_next_hop(&mesh, 0, 2, 1, "recovered-from-stale triangle").await;

    // Missing contributor: with a fresh center that never received
    // B's row, B counts as a legacy peer and must not relay, so the
    // lossy direct edge is the only quality path. Reporting B's
    // profile makes it a relay again.
    let partial_server = PeerCenterServer::new();
    publish_fetch_apply(&mesh, &partial_server, &[1]).await;
    wait_weighted_next_hop(&mesh, 0, 2, 2, "missing-contributor triangle").await;
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.policy, RouteQualityPolicy::Quality as i32);
    assert_eq!(quality.score, Some(215));

    publish_fetch_apply(&mesh, &partial_server, &[]).await;
    wait_weighted_next_hop(&mesh, 0, 2, 1, "profile-restored triangle").await;
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "triangle-restored-payload").await;
    assert!(
        !transits_between(&mesh, 1, 0, 2).is_empty(),
        "restored profile must relay again"
    );

    // Recovery: direct loss clears, traffic returns to the direct
    // edge and stops transiting B.
    inject_symmetric(&mesh, 0, 2, 10, Some(0));
    publish_fetch_apply(&mesh, &partial_server, &[]).await;
    wait_weighted_next_hop(&mesh, 0, 2, 2, "recovered triangle").await;
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "triangle-recovered-payload").await;
    assert!(
        transits_between(&mesh, 1, 0, 2).is_empty(),
        "recovered traffic must not transit the relay"
    );

    // Single remaining route: with the relay link gone the lossy
    // direct edge (215 points) still delivers.
    inject_symmetric(&mesh, 0, 2, 10, Some(1000));
    close_direct_conn(&mesh, 1, 2).await;
    close_direct_conn(&mesh, 2, 1).await;
    publish_fetch_apply(&mesh, &partial_server, &[]).await;
    wait_weighted_next_hop(&mesh, 0, 2, 2, "relay-removed triangle").await;
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.score, Some(215));
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "triangle-single-route").await;
    assert!(
        transits_between(&mesh, 1, 0, 2).is_empty(),
        "traffic without the relay link must use the only direct edge"
    );

    mesh.stop().await;
}

#[tokio::test]
async fn quality_delivery_triangle_disabled_control() {
    let mut mesh = build_mesh(
        "quality-triangle-disabled",
        &triangle_specs(false),
        &[(0, 1), (0, 2), (1, 2)],
    )
    .await;
    inject_symmetric(&mesh, 0, 2, 10, Some(1000));
    inject_symmetric(&mesh, 0, 1, 20, Some(0));
    inject_symmetric(&mesh, 1, 2, 20, Some(0));

    publish_fetch_apply(&mesh, &mesh.server.clone(), &[]).await;
    wait_weighted_next_hop(&mesh, 0, 2, 2, "disabled control triangle").await;

    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "disabled-control-payload").await;
    assert!(
        transits_between(&mesh, 1, 0, 2).is_empty(),
        "disabled control must keep the direct path despite injected loss"
    );
    assert!(
        route_quality(&mesh, 0, 2).await.is_none(),
        "disabled quality routing carries no quality diagnostics"
    );

    mesh.stop().await;
}

#[tokio::test]
async fn quality_delivery_diamond() {
    let specs = [
        spec(11, Ipv4Addr::new(10, 77, 1, 1)),
        spec(22, Ipv4Addr::new(10, 77, 1, 2)),
        spec(33, Ipv4Addr::new(10, 77, 1, 3)),
        spec(44, Ipv4Addr::new(10, 77, 1, 4)),
    ];
    let mut mesh = build_mesh("quality-diamond", &specs, &[(0, 1), (0, 2), (1, 3), (2, 3)]).await;
    // A=0, B=1, C=2, D=3. Via B: 20+20 ms; via C: 25+25 ms.
    inject_symmetric(&mesh, 0, 1, 20, Some(0));
    inject_symmetric(&mesh, 1, 3, 20, Some(0));
    inject_symmetric(&mesh, 0, 2, 25, Some(0));
    inject_symmetric(&mesh, 2, 3, 25, Some(0));

    // Diamond publishes are apply-only: every rebuild below must come
    // from the production need_update routine, never a reinstall.
    let clean = publish_fetch_apply_auto(&mesh, &mesh.server.clone(), &[]).await;
    wait_next_hop_auto(&mesh, 0, 3, 1, "clean diamond").await;

    wait_next_hop_auto(&mesh, 3, 0, 1, "clean diamond reverse").await;
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 3, "diamond-baseline-payload").await;
    assert!(
        transits_between(&mesh, 1, 0, 3)
            .iter()
            .any(|observed| observed.packet_type == PacketType::Data as u8),
        "baseline diamond traffic must transit B"
    );
    assert!(
        transits_between(&mesh, 1, 0, 3).iter().any(|observed| {
            observed.packet_type == PacketType::RelayHandshake as u8 && observed.latency_first
        }),
        "baseline diamond relay handshake must transit B weighted"
    );
    assert!(
        transits_between(&mesh, 2, 0, 3).is_empty(),
        "baseline diamond traffic must not transit C"
    );

    let direct_peers_before: Vec<PeerId> = mesh.peers[0]
        .core
        .get_peer_map()
        .list_peers()
        .into_iter()
        .collect();
    let routes_before: Vec<PeerId> = mesh.peers[0]
        .core
        .get_route()
        .list_routes()
        .await
        .into_iter()
        .map(|route| route.peer_id)
        .collect();

    // Change only the directed B->D loss; RTT and topology stay put.
    inject_edge(&mesh, 1, 3, 20, Some(1000));
    let changed = publish_fetch_apply_auto(&mesh, &mesh.server.clone(), &[]).await;
    assert_ne!(
        changed.digest, clean.digest,
        "remote B->D loss must invalidate the digest"
    );
    let b_to_d = &changed.global_peer_map[&mesh.peer_id(1)].direct_peers[&mesh.peer_id(3)];
    assert_eq!(
        (
            b_to_d.latency_ms,
            b_to_d.quality_rtt_ms,
            b_to_d.loss_rate_bps
        ),
        (20, Some(20), Some(1000)),
        "only B->D loss changed in the fetched map"
    );
    let d_to_b = &changed.global_peer_map[&mesh.peer_id(3)].direct_peers[&mesh.peer_id(1)];
    assert_eq!(d_to_b.loss_rate_bps, Some(0), "reverse edge stays clean");

    let mut direct_peers_after = mesh.peers[0].core.get_peer_map().list_peers();
    let mut direct_peers_before_sorted = direct_peers_before.clone();
    direct_peers_after.sort_unstable();
    direct_peers_before_sorted.sort_unstable();
    assert_eq!(direct_peers_after, direct_peers_before_sorted);
    let mut routes_after: Vec<PeerId> = mesh.peers[0]
        .core
        .get_route()
        .list_routes()
        .await
        .into_iter()
        .map(|route| route.peer_id)
        .collect();
    routes_after.sort_unstable();
    let mut routes_before_sorted = routes_before.clone();
    routes_before_sorted.sort_unstable();
    assert_eq!(routes_after, routes_before_sorted);

    let lossy_transition = wait_next_hop_auto(&mesh, 0, 3, 2, "lossy diamond").await;
    assert!(
        lossy_transition < Duration::from_secs(20),
        "loss-only transition must complete through the automatic path: {lossy_transition:?}"
    );
    let quality = route_quality(&mesh, 0, 3).await.expect("quality route");
    assert_eq!(quality.score, Some(60));

    // The reverse path legitimately stays via B: D->B->A costs
    // 25+25 and never traverses the lossy B->D edge.
    wait_next_hop_auto(&mesh, 3, 0, 1, "lossy diamond reverse").await;
    evict_end_to_end_session(&mesh, 0, 3);
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 3, "diamond-via-c-payload").await;
    let transit_at_c = transits_between(&mesh, 2, 0, 3);
    assert!(
        transit_at_c
            .iter()
            .any(|observed| observed.packet_type == PacketType::Data as u8),
        "lossy diamond traffic must transit C: {transit_at_c:?}"
    );
    assert!(
        transit_at_c.iter().any(|observed| {
            observed.packet_type == PacketType::RelayHandshake as u8 && observed.latency_first
        }),
        "weighted relay handshake must transit C: {transit_at_c:?}"
    );
    // Forward A->D traffic must avoid B; the handshake ack legitimately
    // returns D->A via B (25+25 beats via C and skips the lossy edge).
    assert!(
        transits_between(&mesh, 1, 0, 3)
            .iter()
            .all(|observed| observed.from_peer_id != mesh.peer_id(0)),
        "lossy diamond forward traffic must no longer transit B"
    );

    mesh.stop().await;
}

#[tokio::test]
async fn quality_delivery_fallback_slow_direct_selects_fast_relay() {
    // A's own row never reached the center: A may not act on weights the
    // others cannot see, so its whole weighted table falls back to
    // latency-first, never least-hop.
    // The direct edge is slow (200 ms legacy) but lossy; the relay
    // edges are 25 ms each, so latency-first must pick the relay
    // while the least-hop table keeps naming the direct peer.
    let mut mesh = build_mesh(
        "quality-fallback-slow-direct",
        &triangle_specs(true),
        &[(0, 1), (0, 2), (1, 2)],
    )
    .await;
    inject_symmetric(&mesh, 0, 2, 200, Some(1000));
    inject_symmetric(&mesh, 0, 1, 25, Some(0));
    inject_symmetric(&mesh, 1, 2, 25, Some(0));

    publish_fetch_apply(&mesh, &mesh.server.clone(), &[0]).await;
    wait_weighted_next_hop(&mesh, 0, 2, 1, "fallback slow-direct triangle").await;
    assert_eq!(
        mesh.peers[0]
            .core
            .get_route()
            .get_next_hop(mesh.peer_id(2))
            .await,
        Some(mesh.peer_id(2)),
        "least-hop table keeps the slow direct edge"
    );
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.policy, RouteQualityPolicy::LatencyFirst as i32);
    assert_eq!(
        quality.fallback_reason,
        RouteQualityFallbackReason::MissingProfile as i32
    );
    assert_eq!(quality.blocking_peer_id, Some(mesh.peer_id(0)));
    assert_eq!(quality.score, None);

    evict_end_to_end_session(&mesh, 0, 2);
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "fallback-slow-direct").await;
    assert!(
        transits_between(&mesh, 1, 0, 2)
            .iter()
            .any(|observed| observed.packet_type == PacketType::Data as u8),
        "latency-first fallback must deliver via the fast relay"
    );
    assert!(
        transits_between(&mesh, 1, 0, 2).iter().any(|observed| {
            observed.packet_type == PacketType::RelayHandshake as u8 && observed.latency_first
        }),
        "fallback relay handshake must transit weighted"
    );

    mesh.stop().await;
}

/// Three peers with three different profiles stay on quality routing and
/// relay for each other. The weights are chosen so that A and B would
/// bounce packets to C between them if each used its own for every link.
#[tokio::test]
async fn quality_delivery_relay_with_different_weights() {
    let mut specs = triangle_specs(true);
    (specs[0].quality_loss_weight, specs[0].quality_hop_penalty) = (6, 10);
    (specs[1].quality_loss_weight, specs[1].quality_hop_penalty) = (3, 8);
    let mut mesh = build_mesh(
        "quality-different-weights",
        &specs,
        &[(0, 1), (0, 2), (1, 2)],
    )
    .await;
    inject_symmetric(&mesh, 0, 2, 20, Some(400));
    inject_symmetric(&mesh, 0, 1, 5, Some(0));
    inject_symmetric(&mesh, 1, 2, 90, Some(0));

    publish_fetch_apply(&mesh, &mesh.server.clone(), &[]).await;
    // A->B 15 under A's weights + B->C 98 under B's beats A->C at 126.
    // Latency-first would stay on the 20 ms direct edge.
    for (src_idx, next_idx, score) in [(0, 1, 113), (1, 2, 98)] {
        wait_weighted_next_hop(&mesh, src_idx, 2, next_idx, "different weights").await;
        wait_route_quality(
            &mesh,
            src_idx,
            2,
            RouteQualityPolicy::Quality,
            Some(score),
            "different weights",
        )
        .await;
    }

    evict_end_to_end_session(&mesh, 0, 2);
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "different-weights-relayed").await;
    let transit = transits_between(&mesh, 1, 0, 2);
    assert!(
        transit
            .iter()
            .any(|observed| observed.packet_type == PacketType::Data as u8
                && observed.from_peer_id == mesh.peer_id(0)),
        "B must carry A's data despite its different weights: {transit:?}"
    );

    clear_transits(&mesh);
    send_delivered(&mut mesh, 1, 2, "different-weights-direct").await;
    assert!(
        transits_between(&mesh, 0, 1, 2).is_empty(),
        "B's own traffic to C must not bounce through A"
    );

    mesh.stop().await;
}

/// Peer center as built before quality routing: it stores and serves
/// the same reports, minus every quality field.
#[derive(Clone)]
struct LegacyCenter(PeerCenterServer);

#[async_trait::async_trait]
impl PeerCenterRpc for LegacyCenter {
    type Controller = BaseController;

    async fn report_peers(
        &self,
        ctrl: BaseController,
        mut req: ReportPeersRequest,
    ) -> crate::proto::rpc_types::error::Result<crate::proto::peer_rpc::ReportPeersResponse> {
        if let Some(row) = req.peer_infos.as_mut() {
            row.quality_profile = None;
            for info in row.direct_peers.values_mut() {
                info.quality_rtt_ms = None;
                info.loss_rate_bps = None;
            }
        }
        self.0.report_peers(ctrl, req).await
    }

    async fn get_global_peer_map(
        &self,
        ctrl: BaseController,
        req: GetGlobalPeerMapRequest,
    ) -> crate::proto::rpc_types::error::Result<GetGlobalPeerMapResponse> {
        self.0.get_global_peer_map(ctrl, req).await
    }
}

/// Mixed rollout through the real peer-center jobs: C is an old peer
/// and also the elected primary center, which strips quality fields.
/// The new peers A and B must still exchange quality through their own
/// center and route A -> C around the lossy direct edge.
#[tokio::test]
async fn quality_delivery_mixed_rollout_with_legacy_center() {
    let mut specs = triangle_specs(true);
    specs[2].quality_first = false;
    // Peer ids are random; rebuild until the old peer has the lowest.
    let mut mesh = loop {
        let mesh = build_mesh("quality-mixed-rollout", &specs, &[(0, 1), (0, 2), (1, 2)]).await;
        if mesh.center_id() == mesh.peer_id(2) {
            break mesh;
        }
        mesh.stop().await;
    };
    inject_symmetric(&mesh, 0, 2, 10, Some(1000));
    inject_symmetric(&mesh, 0, 1, 20, Some(0));
    inject_symmetric(&mesh, 1, 2, 20, Some(0));
    for (idx, peer) in mesh.peers.iter().enumerate() {
        peer.peer_center.init().await;
        if idx == 2 {
            peer.core
                .get_peer_rpc_mgr()
                .rpc_server()
                .registry()
                .register(
                    crate::proto::peer_rpc::PeerCenterRpcServer::new(LegacyCenter(
                        mesh.server.clone(),
                    )),
                    &mesh.network_name,
                );
        }
    }

    // Two fetch rounds (15 s apart) may be needed after both reports.
    let deadline = Instant::now() + Duration::from_secs(60);
    let quality = loop {
        let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
        if quality.policy == RouteQualityPolicy::Quality as i32 && quality.score == Some(50) {
            break quality;
        }
        assert!(
            Instant::now() < deadline,
            "mixed rollout never became loss-aware: {quality:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(quality.blocking_peer_id, None);
    wait_weighted_next_hop(&mesh, 0, 2, 1, "mixed rollout").await;

    // The primary really is a stripping center, yet diagnostics on a
    // new peer show the quality fields it routes by.
    let primary = mesh
        .server
        .get_global_peer_map(
            BaseController::default(),
            GetGlobalPeerMapRequest { digest: 0 },
        )
        .await
        .unwrap();
    assert!(primary.global_peer_map.contains_key(&mesh.peer_id(0)));
    assert!(
        primary
            .global_peer_map
            .values()
            .all(|row| row.quality_profile.is_none())
    );
    let shown = mesh.peers[0].peer_center.global_peer_map_snapshot();
    assert!(
        shown.global_peer_map[&mesh.peer_id(0)]
            .quality_profile
            .is_some()
    );

    evict_end_to_end_session(&mesh, 0, 2);
    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "mixed-rollout-payload").await;
    assert!(
        transits_between(&mesh, 1, 0, 2)
            .iter()
            .any(|observed| observed.packet_type == PacketType::Data as u8
                && observed.from_peer_id == mesh.peer_id(0)),
        "new -> old traffic must transit the new relay"
    );

    // The old peer keeps its own legacy routing to A.
    assert!(route_quality(&mesh, 2, 0).await.is_none());
    clear_transits(&mesh);
    send_delivered(&mut mesh, 2, 0, "mixed-rollout-reply").await;
    assert!(
        transits_between(&mesh, 1, 0, 2)
            .iter()
            .all(|observed| observed.packet_type != PacketType::Data as u8),
        "old -> new traffic stays on the old peer's direct route"
    );

    for peer in &mesh.peers {
        peer.peer_center.stop().await;
    }
    mesh.stop().await;
}

#[tokio::test]
async fn quality_delivery_p2p_only_uses_direct() {
    let mut specs = triangle_specs(true);
    specs[0].p2p_only = true;
    let mut mesh = build_mesh("quality-p2p-only", &specs, &[(0, 1), (0, 2), (1, 2)]).await;
    inject_symmetric(&mesh, 0, 2, 10, Some(1000));
    inject_symmetric(&mesh, 0, 1, 20, Some(0));
    inject_symmetric(&mesh, 1, 2, 20, Some(0));

    publish_fetch_apply(&mesh, &mesh.server.clone(), &[]).await;
    // The weighted table would relay, but p2p_only forbids new relay
    // paths and the packet policy drops the weighted request.
    wait_weighted_next_hop(&mesh, 0, 2, 1, "p2p_only weighted table").await;
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.policy, RouteQualityPolicy::P2pOnly as i32);

    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "p2p-only-payload").await;
    assert!(
        transits_between(&mesh, 1, 0, 2).is_empty(),
        "p2p_only traffic must stay on the direct edge"
    );

    mesh.stop().await;
}

#[tokio::test]
async fn quality_delivery_avoided_relay_uses_direct() {
    let mut specs = triangle_specs(true);
    specs[1].avoid_relay_data = true;
    let mut mesh = build_mesh("quality-avoided-relay", &specs, &[(0, 1), (0, 2), (1, 2)]).await;
    inject_symmetric(&mesh, 0, 2, 10, Some(1000));
    inject_symmetric(&mesh, 0, 1, 20, Some(0));
    inject_symmetric(&mesh, 1, 2, 20, Some(0));

    publish_fetch_apply(&mesh, &mesh.server.clone(), &[]).await;
    // Relay avoidance outranks points: the 215-point lossy direct
    // edge beats any path whose first hop avoids relaying.
    wait_weighted_next_hop(&mesh, 0, 2, 2, "avoided-relay triangle").await;
    wait_route_quality(
        &mesh,
        0,
        2,
        RouteQualityPolicy::Quality,
        Some(215),
        "avoided-relay triangle",
    )
    .await;
    let quality = route_quality(&mesh, 0, 2).await.expect("quality route");
    assert_eq!(quality.score, Some(215));

    clear_transits(&mesh);
    send_delivered(&mut mesh, 0, 2, "avoided-relay-payload").await;
    assert!(
        transits_between(&mesh, 1, 0, 2).is_empty(),
        "avoided relay must not carry the traffic"
    );

    mesh.stop().await;
}
