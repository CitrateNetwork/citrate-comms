//! `ws` — the WebSocket transport for the server-blind relay (COMMS-S1 WP-1.6).
//!
//! [`RelayServer`] wraps a [`DeliveryService`] behind a `tokio-tungstenite` socket and
//! pushes delivered envelopes to connected recipients. The wire carries CBOR-framed
//! [`ClientFrame`]/[`ServerFrame`] messages; the SIWE handshake runs over the socket on
//! connect. Everything crossing the wire is opaque MLS ciphertext + routing metadata —
//! the relay still reads nothing.
//!
//! The matching connector, [`RelayClient`], and the frames themselves now live in
//! `comms-wire` and are re-exported below: a program that only talks to a relay should
//! not have to link one.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use comms_proto::{canonical, EnvelopeKind, GroupId, WalletAddress};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

// ─────────────────────── CM2-B-B009: resource bounds ───────────────────────
// The relay is the product's single router + total-order authority (R10); an
// unauthenticated peer must not be able to grow its memory without bound.
/// Largest inbound WebSocket message accepted (tungstenite's default is 64 MiB — far
/// larger than any legitimate envelope; an unauthenticated peer could send it on repeat).
const MAX_WS_MESSAGE_SIZE: usize = 2 * 1024 * 1024; // 2 MiB
/// Largest single WebSocket frame accepted.
const MAX_WS_FRAME_SIZE: usize = 1024 * 1024; // 1 MiB
/// Challenge nonces are issued pre-authentication (they bootstrap SIWE) and inserted
/// into the issuer's nonce store; cap how many one connection may request so an
/// unauthenticated peer cannot inflate that store by looping `Challenge`.
const MAX_CHALLENGES_PER_CONN: u32 = 32;
/// Ceiling on concurrent connections, so the count of live pre-auth connections (and
/// thus the total pre-auth nonce footprint) is bounded regardless of the peer.
const MAX_CONNECTIONS: usize = 4096;

use crate::{DeliveryService, OffboardRequest};

/// Wall-clock millis (the relay daemon is a real process, unlike the deterministic tests).
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ─────────────────────── the client half lives in comms-wire ───────────────────────
//
// `ClientFrame`, `ServerFrame`, `NotifyPush`, `RelayClient` and `WsError` were MOVED
// verbatim to the `comms-wire` crate, so a program can talk to a relay without
// linking the relay itself (RocksDB + axum + the OS keyring). They are re-exported
// here unchanged, so every existing `comms_relay::ws::…` path — including this
// crate's own tests — resolves to exactly the same types.
pub use comms_wire::client::{NotifyPush, RelayClient, WsError};
pub use comms_wire::frames::{ClientFrame, RedeemInviteResult, ServerFrame};

// ─────────────────────────── server ───────────────────────────

/// One live, authenticated connection: its session id, its outbound channel, and a signal
/// that closes it when a newer session of the same wallet supersedes it (comms #52).
#[derive(Clone)]
struct Conn {
    sid: u64,
    tx: mpsc::UnboundedSender<ServerFrame>,
    close: Arc<tokio::sync::Notify>,
}

/// Wallet → its current (newest) session. One live session per wallet.
type Registry = Arc<Mutex<HashMap<WalletAddress, Conn>>>;

/// A server-blind relay served over WebSocket.
pub struct RelayServer {
    service: Arc<Mutex<DeliveryService>>,
    registry: Registry,
    /// Wallet → the session id that asked for tracked delivery (GC-1 review P2). Tracking
    /// applies only while that session is the wallet's current one.
    ack_mode: Arc<Mutex<HashMap<WalletAddress, u64>>>,
    /// Source of per-connection session ids (comms #52).
    next_sid: Arc<std::sync::atomic::AtomicU64>,
    /// When set (via the admin surface), the relay rejects new mutating operations
    /// (submit/onboard/offboard/register/publish) but keeps serving reads.
    paused: Arc<AtomicBool>,
    /// CM2-B-B009: live connection count, capped at [`MAX_CONNECTIONS`].
    conns: Arc<AtomicUsize>,
    /// Tests only: pause a connection's teardown right after its ownership check, to drive
    /// the close-versus-sign-in race deterministically (`reached`, then wait for `resume`).
    #[cfg(test)]
    teardown_pause: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

impl RelayServer {
    pub fn new(service: DeliveryService) -> Arc<Self> {
        Arc::new(Self {
            service: Arc::new(Mutex::new(service)),
            registry: Arc::new(Mutex::new(HashMap::new())),
            ack_mode: Arc::new(Mutex::new(HashMap::new())),
            next_sid: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            paused: Arc::new(AtomicBool::new(false)),
            conns: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            teardown_pause: Mutex::new(None),
        })
    }

    /// Whether the relay is currently paused (rejecting mutations).
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Pause/resume new mutating operations (driven by the admin surface).
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    /// Whether `wallet`'s current session gets tracked delivery (introspection/tests).
    pub async fn is_tracked(&self, wallet: &WalletAddress) -> bool {
        let current = self.registry.lock().await.get(wallet).map(|c| c.sid);
        current.is_some() && self.ack_mode.lock().await.get(wallet).copied() == current
    }

    /// Number of currently-connected, authenticated wallets.
    pub async fn connected(&self) -> usize {
        self.registry.lock().await.len()
    }

    /// The relay's logical domain (bound in the SIWE handshake).
    pub async fn domain(&self) -> String {
        self.service.lock().await.domain().to_string()
    }

    /// Drop mailbox entries older than the TTL (see
    /// [`DeliveryService::expire_mailboxes`]). Returns how many were dropped.
    pub async fn expire_mailboxes(&self, now_ms: u64) -> Result<usize, crate::RelayError> {
        self.service.lock().await.expire_mailboxes(now_ms)
    }

    /// `(group_count, audit_record_count)` — for the admin health snapshot.
    pub async fn snapshot(&self) -> (usize, usize) {
        let svc = self.service.lock().await;
        (svc.group_count(), svc.audit().len())
    }

    /// Bind and start accepting connections. Returns the bound address (use port 0 to
    /// let the OS choose) and the accept-loop task handle.
    pub async fn bind(
        self: Arc<Self>,
        addr: &str,
    ) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                // CM2-B-B009: bound concurrent connections. Over the cap we drop the
                // socket immediately rather than spawn an unbounded task/nonce footprint.
                if self.conns.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    drop(stream);
                    continue;
                }
                self.conns.fetch_add(1, Ordering::Relaxed);
                let server = self.clone();
                tokio::spawn(async move {
                    let _ = server.clone().handle_conn(stream).await;
                    server.conns.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
        Ok((local, handle))
    }

    async fn handle_conn(self: Arc<Self>, stream: TcpStream) -> Result<(), WsError> {
        // CM2-B-B009: cap inbound message/frame size (tungstenite defaults to 64 MiB).
        let config = WebSocketConfig {
            max_message_size: Some(MAX_WS_MESSAGE_SIZE),
            max_frame_size: Some(MAX_WS_FRAME_SIZE),
            ..Default::default()
        };
        let ws = tokio_tungstenite::accept_async_with_config(stream, Some(config))
            .await
            .map_err(|e| WsError::Ws(e.to_string()))?;
        let (mut write, mut read) = ws.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ServerFrame>();

        // Writer task: serialize outbound frames to the socket.
        let writer = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if let Ok(bytes) = canonical::to_vec(&frame) {
                    if write.send(Message::Binary(bytes)).await.is_err() {
                        break;
                    }
                }
            }
        });

        // Issue the SIWE challenge immediately.
        let nonce = {
            let mut svc = self.service.lock().await;
            svc.issue_challenge(now_ms())
        };
        let _ = out_tx.send(ServerFrame::Challenge { nonce });

        let mut authed: Option<WalletAddress> = None;
        // GC-1 review P2: set by EnableDeliveryAcks, which a client sends before it
        // authenticates, so even the sign-in delivery pass is tracked.
        let mut wants_acks = false;
        // comms #52: this connection's session id, and the signal that closes it when a newer
        // session of the same wallet signs in.
        let conn = Conn {
            sid: self.next_sid.fetch_add(1, Ordering::Relaxed),
            tx: out_tx.clone(),
            close: Arc::new(tokio::sync::Notify::new()),
        };
        // CM2-B-B009: the auto-issued challenge above counts as the first.
        let mut challenge_count: u32 = 1;
        loop {
            let msg = tokio::select! {
                m = read.next() => m,
                // Superseded by a newer session of the same wallet (comms #52 review P3).
                _ = conn.close.notified() => break,
            };
            let Some(msg) = msg else { break };
            let bytes = match msg {
                Ok(Message::Binary(b)) => b,
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => continue,
            };
            match canonical::from_slice::<ClientFrame>(bytes.as_ref()) {
                Ok(frame) => {
                    // CM2-B-B009: rate-cap pre-auth challenge requests per connection so a
                    // peer cannot inflate the nonce store by looping `Challenge`.
                    if matches!(frame, ClientFrame::Challenge) {
                        challenge_count += 1;
                        if challenge_count > MAX_CHALLENGES_PER_CONN {
                            let _ = out_tx.send(ServerFrame::Error {
                                message: "too many challenge requests".into(),
                            });
                            continue;
                        }
                    }
                    self.dispatch(frame, &conn, &mut authed, &mut wants_acks)
                        .await
                }
                Err(_) => {
                    let _ = out_tx.send(ServerFrame::Error {
                        message: "malformed frame".into(),
                    });
                }
            }
        }

        if let Some(w) = authed {
            // One live session per wallet: the newest sign-in owns the wallet's registration,
            // ack tracking and authenticated session (comms #51). Tear them down only if this
            // connection still owns them; an older session closing after a newer one signed in
            // leaves the newer one working.
            //
            // Every step below is keyed by this connection's session id and checks it under
            // its own lock, so a newer session that signs in at any point during this
            // teardown is never touched (comms #52 review P2).
            {
                let mut reg = self.registry.lock().await;
                if reg.get(&w).is_some_and(|c| c.sid == conn.sid) {
                    reg.remove(&w);
                }
            }
            #[cfg(test)]
            {
                let pause = self.teardown_pause.lock().await.take();
                if let Some((reached, resume)) = pause {
                    reached.notify_one();
                    resume.notified().await;
                }
            }
            {
                let mut am = self.ack_mode.lock().await;
                if am.get(&w) == Some(&conn.sid) {
                    am.remove(&w);
                }
            }
            {
                let mut svc = self.service.lock().await;
                // Unacknowledged tracked deliveries go out again on the next session.
                svc.release_in_flight_for(&w, conn.sid);
                // CM2-B-A011 / B019: end the authenticated session on disconnect so it does
                // not persist for the process lifetime (no revocation + unbounded growth).
                svc.end_session_for(&w, conn.sid);
            }
        }
        writer.abort();
        Ok(())
    }

    async fn dispatch(
        &self,
        frame: ClientFrame,
        conn: &Conn,
        authed: &mut Option<WalletAddress>,
        wants_acks: &mut bool,
    ) {
        let out_tx = &conn.tx;
        let now = now_ms();
        // comms #54 (GC-1): once a newer connection of the same wallet supersedes this one,
        // refuse any in-flight frame that was already read before the close signal was observed.
        if let Some(addr) = *authed {
            if !matches!(
                frame,
                ClientFrame::Challenge | ClientFrame::Authenticate { .. }
            ) {
                let is_current = self
                    .registry
                    .lock()
                    .await
                    .get(&addr)
                    .is_some_and(|cur| cur.sid == conn.sid);
                if !is_current {
                    return send_err(out_tx, "session superseded");
                }
            }
        }
        // Pause gate: while paused, reject new mutating operations (reads still work).
        let mutating = matches!(
            frame,
            ClientFrame::PublishKeyPackage(_)
                | ClientFrame::TakeKeyPackage { .. }
                | ClientFrame::RegisterGroup { .. }
                | ClientFrame::Onboard { .. }
                | ClientFrame::Submit(_)
                | ClientFrame::SubmitClaim(_)
                | ClientFrame::Offboard { .. }
                | ClientFrame::PublishInvite { .. }
                | ClientFrame::RevokeInvite { .. }
                | ClientFrame::RedeemInvite { .. }
        );
        if mutating && self.is_paused() {
            return send_err(out_tx, "relay is paused");
        }
        match frame {
            ClientFrame::Challenge => {
                let nonce = { self.service.lock().await.issue_challenge(now) };
                let _ = out_tx.send(ServerFrame::Challenge { nonce });
            }
            ClientFrame::Authenticate { message, signature } => {
                let sig: [u8; 65] = match signature.as_slice().try_into() {
                    Ok(s) => s,
                    Err(_) => return send_err(out_tx, "signature must be 65 bytes"),
                };
                let result = {
                    let mut svc = self.service.lock().await;
                    svc.authenticate(&message, &sig, now).inspect(|addr| {
                        // This connection now owns the wallet's service session.
                        svc.bind_session(addr, conn.sid);
                    })
                };
                match result {
                    Ok(addr) => {
                        let superseded = self.registry.lock().await.insert(addr, conn.clone());
                        if *wants_acks {
                            self.ack_mode.lock().await.insert(addr, conn.sid);
                        } else {
                            self.ack_mode.lock().await.remove(&addr);
                        }
                        // One live session per wallet: close the one this replaces, instead of
                        // leaving it half-working (comms #52 review P3). Its teardown is keyed
                        // by its own session id, so it cannot touch this one.
                        if let Some(old) = superseded.filter(|o| o.sid != conn.sid) {
                            old.close.notify_one();
                        }
                        *authed = Some(addr);
                        let _ = out_tx.send(ServerFrame::Authenticated { address: addr });
                        // comms#4: hand over whatever waited while this wallet was away,
                        // including across a relay restart, without waiting for the next
                        // submit to trigger a delivery pass.
                        self.deliver_pending().await;
                    }
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::EnableDeliveryAcks => {
                // Connection-local opt-in; touches no group or directory state until the
                // session authenticates.
                *wants_acks = true;
                ack(out_tx, None);
                if let Some(addr) = *authed {
                    self.ack_mode.lock().await.insert(addr, conn.sid);
                    self.service
                        .lock()
                        .await
                        .release_in_flight_for(&addr, conn.sid);
                    self.deliver_pending().await;
                }
            }
            ClientFrame::AckDelivered { arrivals } => {
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = { self.service.lock().await.ack(&addr, &arrivals) };
                match r {
                    Ok(_) => ack(out_tx, None),
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::PublishKeyPackage(pubn) => {
                // FWA-C11-01 (sweep): bind the publication's `wallet` to THIS
                // connection's authenticated principal. The wallet-binding attestation
                // already cryptographically proves control of `pubn.wallet`, but we also
                // refuse a session publishing under any identity other than its own — no
                // WS handler may write a client-named identity that differs from `authed`.
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                if pubn.wallet != addr {
                    return send_err(
                        out_tx,
                        "key package wallet does not match the authenticated session",
                    );
                }
                let r = { self.service.lock().await.publish_key_package(pubn, now) };
                match r {
                    Ok(_) => ack(out_tx, None),
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::TakeKeyPackage { wallet, suite } => {
                // CM2-B-A004: consuming a wallet's one-time KeyPackage is destructive
                // (it pops the directory and persists the result). It MUST require an
                // authenticated session — otherwise any unauthenticated network peer
                // who knows a target's (public) address drains every KeyPackage the
                // victim publishes, so they can never be invited to a channel.
                let Some(_addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let kp = {
                    self.service
                        .lock()
                        .await
                        .take_key_package_for(&wallet, suite)
                };
                let _ = out_tx.send(ServerFrame::KeyPackage(kp));
            }
            ClientFrame::SubmitClaim(sub) => {
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = { self.service.lock().await.submit_claim(&addr, sub) };
                match r {
                    Ok(_) => ack(out_tx, None),
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::PollClaims { token_hash } => {
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = { self.service.lock().await.poll_claims(&addr, &token_hash) };
                match r {
                    Ok(claims) => {
                        let _ = out_tx.send(ServerFrame::Claims(claims));
                    }
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::RegisterGroup { group_id } => {
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = {
                    self.service
                        .lock()
                        .await
                        .register_group(group_id, addr, now)
                };
                match r {
                    Ok(_) => ack(out_tx, None),
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::Onboard {
                group_id,
                joiner,
                admin_assertion,
                welcome,
                ratchet_tree,
            } => {
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = {
                    self.service.lock().await.onboard(
                        group_id,
                        addr,
                        admin_assertion.as_ref(),
                        joiner,
                        welcome,
                        ratchet_tree,
                        now,
                    )
                };
                match r {
                    Ok(_) => {
                        ack(out_tx, None);
                        self.deliver_pending().await;
                    }
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::Submit(env) => {
                // FWA-C11-01: bind the envelope's sender to THIS connection's
                // authenticated principal — never trust the frame's sender field.
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                // Routing metadata for the advisory Notify fan-out (E-5 WP-3) — captured
                // before the envelope moves into the service. Metadata only.
                let (group_id, kind, recipients) = (env.group_id, env.kind, env.recipients.clone());
                let r = { self.service.lock().await.submit_as(addr, env, now) };
                match r {
                    Ok(seq) => {
                        ack(out_tx, Some(seq));
                        self.deliver_pending().await;
                        self.notify_recipients(group_id, kind, seq, &recipients, addr)
                            .await;
                    }
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::RatchetTree { group_id } => {
                // CM2-B-A004: the public ratchet tree and the roster are group state;
                // serving them to an unauthenticated peer lets anyone holding a group
                // id — including a *removed* member, who keeps it forever — keep
                // reading membership after eviction. Gate on an authenticated session.
                let Some(_addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let rt = {
                    self.service
                        .lock()
                        .await
                        .ratchet_tree(&group_id)
                        .map(|s| s.to_vec())
                };
                let _ = out_tx.send(ServerFrame::RatchetTree(rt));
            }
            ClientFrame::GroupMembers { group_id } => {
                // CM2-B-A004: the roster is group state, not public.
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                // CIT-COMMS-003: bind the roster read to MEMBERSHIP, not merely to any
                // authenticated session. The wallet set is the group's social graph;
                // only a member should read it. (RatchetTree stays session-gated because
                // a joiner needs it to process its Welcome before it is a member.)
                let members = self.service.lock().await.group_members(&group_id);
                match &members {
                    Some(roster) if roster.contains(&addr) => {
                        let _ = out_tx.send(ServerFrame::Members(members));
                    }
                    _ => send_err(out_tx, "not a member of this group"),
                }
            }
            ClientFrame::GrantGeneration { group_id, member } => {
                // Membership metadata: answered only to an authenticated member of the group.
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let svc = self.service.lock().await;
                if svc.grant_generation(&group_id, &addr).is_none() {
                    return send_err(out_tx, "not a member of this group");
                }
                let g = svc.grant_generation(&group_id, &member);
                drop(svc);
                let _ = out_tx.send(ServerFrame::GrantGeneration(g));
            }
            ClientFrame::PublishInvite {
                group_id,
                token_hash,
                group_info,
                expires_at,
            } => {
                // INVITE-S2: bind the inviter to THIS connection's authenticated principal
                // (never a client-named identity) — a session may only mint invites as
                // itself, and only into a group it is a member of.
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = {
                    self.service
                        .lock()
                        .await
                        .publish_invite(addr, group_id, token_hash, group_info, expires_at)
                };
                match r {
                    Ok(_) => ack(out_tx, None),
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::RevokeInvite {
                token_hash,
                report_used,
            } => {
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = {
                    self.service
                        .lock()
                        .await
                        .revoke_invite(addr, token_hash, report_used)
                };
                match r {
                    Ok(_) => ack(out_tx, None),
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
            ClientFrame::RedeemInvite {
                group_id,
                token,
                key_package,
            } => {
                // INVITE-S2: the redeemer is SIWE-authenticated (but need not yet be a
                // member — this is the self-admit path). Bind the joiner identity that is
                // recorded in the referral + added to the roster to the session principal.
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = {
                    self.service.lock().await.redeem_invite(
                        addr,
                        group_id,
                        &token,
                        &key_package,
                        now,
                    )
                };
                let result = match r {
                    Ok((group_info, epoch)) => RedeemInviteResult::Ok { group_info, epoch },
                    // A typed business refusal is delivered IN-BAND (fail-closed reason),
                    // not as a transport error, so the client can branch on it.
                    Err(crate::RelayError::InviteRedeem(reason)) => RedeemInviteResult::Err(reason),
                    Err(e) => return send_err(out_tx, &e.to_string()),
                };
                let _ = out_tx.send(ServerFrame::RedeemInvite(result));
            }
            ClientFrame::Offboard {
                group_id,
                removed,
                admin_assertion,
                remove_commit,
                ratchet_tree,
            } => {
                let Some(addr) = *authed else {
                    return send_err(out_tx, "not authenticated");
                };
                let r = {
                    self.service.lock().await.offboard(
                        OffboardRequest {
                            group_id,
                            admin: addr,
                            admin_assertion: admin_assertion.as_ref(),
                            removed,
                            remove_commit,
                            ratchet_tree,
                        },
                        now,
                    )
                };
                match r {
                    Ok(seq) => {
                        ack(out_tx, Some(seq));
                        self.deliver_pending().await;
                    }
                    Err(e) => send_err(out_tx, &e.to_string()),
                }
            }
        }
    }

    /// Drain the mailboxes of all connected wallets and push their envelopes. Locks the
    /// registry and the service one at a time (never nested) to avoid deadlock.
    async fn deliver_pending(&self) {
        let targets: Vec<(WalletAddress, Conn)> = {
            self.registry
                .lock()
                .await
                .iter()
                .map(|(w, c)| (*w, c.clone()))
                .collect()
        };
        let tracked = self.ack_mode.lock().await.clone();
        let mut svc = self.service.lock().await;
        for (wallet, c) in targets {
            let tx = c.tx;
            // GC-1 review P2: a session that asked for acks gets tracked deliveries; the rows
            // stay until it acknowledges them.
            if tracked.get(&wallet) == Some(&c.sid) {
                for (arrival, envelope) in svc.take_for_ack_for(&wallet, c.sid) {
                    let _ = tx.send(ServerFrame::DeliverTracked { arrival, envelope });
                }
                continue;
            }
            match svc.fetch(&wallet) {
                Ok(envs) => {
                    for env in envs {
                        let _ = tx.send(ServerFrame::Deliver(env));
                    }
                }
                // The mailbox is left intact on a store error, so nothing is lost: the
                // next delivery pass retries it.
                Err(e) => eprintln!("relay: mailbox fetch failed, will retry: {e}"),
            }
        }
    }

    /// E-5 WP-3: push an advisory [`ServerFrame::Notify`] to each *connected* recipient
    /// of an accepted Submit, excluding the sender (whose response channel is mid
    /// request/response and who needs no ping about their own message). Best-effort:
    /// disconnected recipients simply miss the ping — the envelope itself still waits
    /// in their mailbox, so nothing is lost but latency. Never ordering-relevant.
    async fn notify_recipients(
        &self,
        group_id: GroupId,
        kind: EnvelopeKind,
        group_seq: u64,
        recipients: &[WalletAddress],
        sender: WalletAddress,
    ) {
        let registry = self.registry.lock().await;
        for r in recipients {
            if *r == sender {
                continue;
            }
            if let Some(c) = registry.get(r) {
                let _ = c.tx.send(ServerFrame::Notify {
                    group_id,
                    kind,
                    group_seq,
                });
            }
        }
    }
}

fn ack(tx: &mpsc::UnboundedSender<ServerFrame>, seq: Option<u64>) {
    let _ = tx.send(ServerFrame::Ack { seq });
}
fn send_err(tx: &mpsc::UnboundedSender<ServerFrame>, message: &str) {
    let _ = tx.send(ServerFrame::Error {
        message: message.to_string(),
    });
}

// ─────────────────────────── client ───────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── comms #52 review P2: a stale teardown must not touch a newer session ──

    fn siwe_for(
        w: &comms_core::identity::EthWallet,
        domain: &str,
        nonce: String,
    ) -> comms_core::identity::SiweMessage {
        let now = now_ms();
        comms_core::identity::SiweMessage {
            domain: domain.into(),
            address: w.address(),
            statement: "Sign in to citrate-comms".into(),
            uri: format!("wss://{domain}"),
            version: "1".into(),
            chain_id: comms_proto::CITRATE_CHAIN_ID,
            nonce,
            issued_at_ms: now,
            expiration_ms: now + 600_000,
        }
    }

    async fn tracked_client(url: &str, w: &comms_core::identity::EthWallet) -> RelayClient {
        let (c, nonce) = RelayClient::connect(url).await.unwrap();
        assert!(c.enable_delivery_acks().await.unwrap());
        let msg = siwe_for(w, "relay.citrate.ai", nonce);
        let sig = w.sign_siwe(&msg);
        c.authenticate(msg, sig).await.unwrap();
        c
    }

    #[tokio::test]
    async fn a_superseded_session_is_closed_by_the_relay() {
        // comms #52 review P3: when the same wallet signs in again, the older socket is closed
        // instead of being left half-working (no pushes, but still accepting requests).
        use comms_core::identity::EthWallet;
        use tokio_tungstenite::tungstenite::Message as M;
        let bob = EthWallet::generate();
        let svc = DeliveryService::new("relay.citrate.ai", bob.address(), 0).unwrap();
        let server = RelayServer::new(svc);
        let (addr, _h) = server.clone().bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{addr}");
        let (mut old, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let nonce = loop {
            if let Some(Ok(M::Binary(b))) = old.next().await {
                if let Ok(ServerFrame::Challenge { nonce }) = canonical::from_slice(b.as_ref()) {
                    break nonce;
                }
            }
        };
        let msg = siwe_for(&bob, "relay.citrate.ai", nonce);
        let sig = bob.sign_siwe(&msg);
        let f = ClientFrame::Authenticate {
            message: msg,
            signature: sig.to_vec(),
        };
        old.send(M::Binary(canonical::to_vec(&f).unwrap()))
            .await
            .unwrap();
        let _new = tracked_client(&url, &bob).await;
        let closed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                match old.next().await {
                    None | Some(Err(_)) | Some(Ok(M::Close(_))) => break true,
                    Some(Ok(_)) => continue,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(closed, "the relay must close the superseded socket");
    }

    #[tokio::test]
    async fn a_frame_dispatched_after_supersede_is_refused() {
        // comms #54 (GC-1): a frame the old connection already read before seeing its close
        // signal must be refused once a newer session owns the wallet in the registry.
        use comms_core::identity::EthWallet;
        let bob = EthWallet::generate();
        let svc = DeliveryService::new("relay.citrate.ai", bob.address(), 0).unwrap();
        let server = RelayServer::new(svc);

        let (old_tx, mut old_rx) = mpsc::unbounded_channel();
        let old_conn = Conn {
            sid: 1,
            tx: old_tx,
            close: Arc::new(tokio::sync::Notify::new()),
        };
        let mut old_authed = None;
        let mut old_acks = false;
        let nonce1 = server.service.lock().await.issue_challenge(now_ms());
        let msg1 = siwe_for(&bob, "relay.citrate.ai", nonce1);
        let sig1 = bob.sign_siwe(&msg1);
        server
            .dispatch(
                ClientFrame::Authenticate {
                    message: msg1,
                    signature: sig1.to_vec(),
                },
                &old_conn,
                &mut old_authed,
                &mut old_acks,
            )
            .await;
        assert!(matches!(
            old_rx.try_recv(),
            Ok(ServerFrame::Authenticated { .. })
        ));

        // Same wallet signs in on a newer connection, superseding sid 1.
        let (new_tx, mut new_rx) = mpsc::unbounded_channel();
        let new_conn = Conn {
            sid: 2,
            tx: new_tx,
            close: Arc::new(tokio::sync::Notify::new()),
        };
        let mut new_authed = None;
        let mut new_acks = false;
        let nonce2 = server.service.lock().await.issue_challenge(now_ms());
        let msg2 = siwe_for(&bob, "relay.citrate.ai", nonce2);
        let sig2 = bob.sign_siwe(&msg2);
        server
            .dispatch(
                ClientFrame::Authenticate {
                    message: msg2,
                    signature: sig2.to_vec(),
                },
                &new_conn,
                &mut new_authed,
                &mut new_acks,
            )
            .await;
        assert!(matches!(
            new_rx.try_recv(),
            Ok(ServerFrame::Authenticated { .. })
        ));

        // An in-flight stateful frame dispatched on the superseded connection is refused
        // and mutates no relay state.
        let gid = GroupId([0x54; 32]);
        server
            .dispatch(
                ClientFrame::RegisterGroup { group_id: gid },
                &old_conn,
                &mut old_authed,
                &mut old_acks,
            )
            .await;
        match old_rx.try_recv() {
            Ok(ServerFrame::Error { message }) => {
                assert!(
                    message.contains("superseded"),
                    "expected superseded error, got: {message}"
                );
            }
            other => panic!("expected Error for superseded frame, got: {other:?}"),
        }
        assert!(
            server.service.lock().await.group_members(&gid).is_none(),
            "superseded frame must not mutate relay state"
        );

        // The newer session still works normally.
        server
            .dispatch(
                ClientFrame::RegisterGroup { group_id: gid },
                &new_conn,
                &mut new_authed,
                &mut new_acks,
            )
            .await;
        assert!(matches!(new_rx.try_recv(), Ok(ServerFrame::Ack { .. })));
        assert!(server.service.lock().await.group_members(&gid).is_some());
    }

    #[tokio::test]
    async fn a_teardown_paused_after_its_ownership_check_cannot_touch_a_newer_session() {
        use comms_core::identity::EthWallet;
        use comms_proto::{Envelope, EpochId};
        use tokio_tungstenite::tungstenite::Message as M;
        let alice = EthWallet::generate();
        let bob = EthWallet::generate();
        let gid = GroupId([0x7a; 32]);
        let env = |from: WalletAddress, ct: &[u8], to: WalletAddress| Envelope {
            group_id: gid,
            epoch: EpochId(1),
            kind: EnvelopeKind::Application,
            sender: from,
            recipients: vec![to],
            ciphertext: ct.to_vec(),
            group_seq: None,
        };
        let svc = DeliveryService::new("relay.citrate.ai", alice.address(), 0).unwrap();
        let server = RelayServer::new(svc);
        let (addr, _h) = server.clone().bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{addr}");

        let alice_c = tracked_client(&url, &alice).await;
        alice_c.register_group(gid).await.unwrap();
        alice_c
            .onboard(
                gid,
                bob.address(),
                None,
                Envelope {
                    kind: EnvelopeKind::Welcome,
                    ..env(alice.address(), b"welcome", bob.address())
                },
                b"rt".to_vec(),
            )
            .await
            .unwrap();

        // Old session: a raw socket, so it really closes.
        let (mut old, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let nonce = loop {
            if let Some(Ok(M::Binary(b))) = old.next().await {
                if let Ok(ServerFrame::Challenge { nonce }) = canonical::from_slice(b.as_ref()) {
                    break nonce;
                }
            }
        };
        let msg = siwe_for(&bob, "relay.citrate.ai", nonce);
        let sig = bob.sign_siwe(&msg);
        for f in [
            ClientFrame::EnableDeliveryAcks,
            ClientFrame::Authenticate {
                message: msg,
                signature: sig.to_vec(),
            },
        ] {
            old.send(M::Binary(canonical::to_vec(&f).unwrap()))
                .await
                .unwrap();
        }
        loop {
            if let Some(Ok(M::Binary(b))) = old.next().await {
                if let Ok(ServerFrame::Authenticated { .. }) = canonical::from_slice(b.as_ref()) {
                    break;
                }
            }
        }

        // Pause the old connection's teardown right after its ownership check.
        let reached = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        *server.teardown_pause.lock().await = Some((reached.clone(), resume.clone()));
        old.close(None).await.unwrap();
        reached.notified().await;

        // While it is paused, bob signs in again.
        let new = tracked_client(&url, &bob).await;
        resume.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // The newer session is still tracked, still signed in, and still gets pushes.
        assert!(
            server.is_tracked(&bob.address()).await,
            "the stale teardown cleared the newer session's ack mode"
        );
        assert!(
            server.service.lock().await.has_session(&bob.address()),
            "the stale teardown ended the newer session"
        );
        alice_c
            .submit(env(alice.address(), b"after-race", bob.address()))
            .await
            .unwrap();
        let mut got = Vec::new();
        while let Ok(Some(e)) =
            tokio::time::timeout(std::time::Duration::from_millis(800), new.next_delivered()).await
        {
            got.push(e.ciphertext);
        }
        assert!(got.contains(&b"after-race".to_vec()), "{got:?}");
    }

    /// WP-4.6: `connect` fails closed on a remote `ws://` endpoint — and does so BEFORE
    /// dialing, so it resolves instantly even though nothing is listening. (The
    /// `connect_insecure` opt-in bypassing the guard is covered by the `endpoint` policy
    /// tests, which avoid an actual hang-prone dial.)
    #[tokio::test]
    async fn connect_refuses_remote_plaintext_before_dialing() {
        let refused = RelayClient::connect("ws://relay.example.com:8787")
            .await
            .err();
        assert!(
            matches!(refused, Some(WsError::InsecureEndpoint(_))),
            "remote ws:// must be refused"
        );
        // wss:// is permitted by the guard (then fails on the dial, not the policy).
        let dial = RelayClient::connect("wss://127.0.0.1:1").await.err();
        assert!(
            !matches!(dial, Some(WsError::InsecureEndpoint(_))),
            "wss must pass the guard"
        );
    }

    /// FWA-C11-01 **TRIPWIRE (Class-A)** — static guard over this file's own source.
    ///
    /// Every WS dispatch arm that hands a client frame to the delivery service MUST bind
    /// the principal to the connection's authenticated `addr` (`submit_as(addr, …)` /
    /// `onboard(group, addr, …)`), NEVER the trusted private `submit(…)`/un-bound path.
    /// This test fails if a future edit reintroduces an un-bound `service…submit(` or
    /// forwards `Submit`/`PublishKeyPackage` without the session-binding check — so the
    /// FWA-C11-01 sender-spoofing fix cannot silently regress.
    #[test]
    fn tripwire_ws_dispatch_binds_every_client_identity_to_session() {
        let src = include_str!("ws.rs");
        // Isolate the dispatch function body (where frames are handled).
        let dispatch = src
            .split("async fn dispatch(")
            .nth(1)
            .and_then(|s| s.split("\n    async fn deliver_pending").next())
            .expect("dispatch fn present");

        // Class-A: the un-bound private `submit` must NEVER be reached from the WS layer.
        assert!(
            !dispatch.contains(".submit("),
            "TRIPWIRE: WS dispatch reached the un-bound `submit(` — client `sender` must be bound \
             via `submit_as(addr, …)` (FWA-C11-01 regression)"
        );
        // The Submit arm must route through the sender-binding entry point.
        assert!(
            dispatch.contains("submit_as(addr, env, now)"),
            "TRIPWIRE: the Submit arm must call `submit_as(addr, env, now)` to bind the sender"
        );
        // The KeyPackage publication must be checked against the authenticated session.
        assert!(
            dispatch.contains("pubn.wallet != addr"),
            "TRIPWIRE: PublishKeyPackage must reject a wallet != the authenticated session"
        );

        // CM2-B-A004 **TRIPWIRE** — every dispatch arm that touches directory/group
        // state MUST sit behind the `*authed` session guard. Challenge and
        // Authenticate are the ONLY arms allowed to run unauthenticated (they
        // establish the session). This fails if a future edit reintroduces an
        // unauthenticated TakeKeyPackage / RatchetTree / GroupMembers (or any other
        // stateful frame).
        for header in [
            "ClientFrame::PublishKeyPackage",
            "ClientFrame::TakeKeyPackage",
            "ClientFrame::SubmitClaim",
            "ClientFrame::PollClaims",
            "ClientFrame::RegisterGroup",
            "ClientFrame::Onboard",
            "ClientFrame::Submit(",
            "ClientFrame::RatchetTree",
            "ClientFrame::GroupMembers",
            "ClientFrame::GrantGeneration",
            "ClientFrame::Offboard",
        ] {
            // Use the LAST occurrence (the match arm, never the earlier `matches!`
            // pause-list), then bound the slice to this arm's own body — arms are
            // separated by a 12-space-indented `ClientFrame::` on its own line.
            let start = dispatch
                .rfind(header)
                .unwrap_or_else(|| panic!("dispatch arm {header} present"));
            let body = dispatch[start..]
                .split("\n            ClientFrame::")
                .next()
                .unwrap_or("");
            assert!(
                body.contains("*authed"),
                "TRIPWIRE (CM2-B-A004): dispatch arm {header} must be behind the `*authed` \
                 session guard — unauthenticated access to group/directory state"
            );
        }
    }

    /// E-5 WP-3 **schema test (server-blind invariant)** — the advisory Notify frame
    /// carries routing metadata ONLY. We introspect the actual wire encoding (canonical
    /// CBOR → Value) and assert the field set is EXACTLY `{group_id, kind, group_seq}`:
    /// no ciphertext, no body, no content — and no future field can sneak in without
    /// consciously editing this exact-set assertion.
    #[test]
    fn notify_frame_is_metadata_only() {
        let frame = ServerFrame::Notify {
            group_id: GroupId([7; 32]),
            kind: comms_proto::EnvelopeKind::Application,
            group_seq: 42,
        };
        let bytes = canonical::to_vec(&frame).unwrap();
        let value: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();

        // serde externally-tagged enum → { "Notify": { <fields> } }.
        let outer = value.as_map().expect("enum encodes as a map");
        assert_eq!(outer.len(), 1);
        let (tag, inner) = &outer[0];
        assert_eq!(tag.as_text(), Some("Notify"));
        let fields: Vec<&str> = inner
            .as_map()
            .expect("variant fields encode as a map")
            .iter()
            .map(|(k, _)| k.as_text().unwrap())
            .collect();

        let mut sorted = fields.clone();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            vec!["group_id", "group_seq", "kind"],
            "Notify must carry EXACTLY group_id/kind/group_seq"
        );
        for forbidden in [
            "ciphertext",
            "body",
            "content",
            "plaintext",
            "payload",
            "text",
            "envelope",
        ] {
            assert!(
                !fields.contains(&forbidden),
                "Notify must never carry `{forbidden}` (server-blind invariant)"
            );
        }
    }
}
