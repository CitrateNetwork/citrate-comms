//! The daemon's loopback JSON-per-line IPC — the surface the lean client (citrate-core Commons)
//! speaks. Requests/responses are line-delimited JSON; `handle_request` maps one request onto the
//! [`MemberDaemon`] and is pure over it (socket-free), so it is tested directly.
//!
//! Ids cross the wire as hex (group id = 32-byte, member = 20-byte address); the dispatcher parses
//! them, so a malformed id is an honest `Error` response, never a panic.

use serde::{Deserialize, Serialize};

use comms_proto::{GroupId, Role, RoleAssertion, WalletAddress};

use crate::MemberDaemon;

/// A request from the client. `op` tags the variant.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Request {
    CreateGroup {
        name: String,
    },
    ListGroups,
    /// Add a member (who must have published a key package to the relay) to a group.
    AddMember {
        group: String,
        member: String,
    },
    Send {
        group: String,
        text: String,
    },
    /// Drain + decrypt the owner's mailbox for a group.
    Poll {
        group: String,
    },
    /// The (wallet, role) roster of a group.
    Roster {
        group: String,
    },
    /// CONNECT-S1 — submit a sealed claim to the server-blind claims-inbox (invitee). Both hex.
    SubmitClaim {
        token_hash: String,
        ciphertext: String,
    },
    /// CONNECT-S1 — poll the claims-inbox by invite token hash (owner). Hex.
    PollClaims {
        token_hash: String,
    },
    /// INVITE-S2 — owner mints a single-use, group-bound invite. `tokenHash` is 32-byte hex
    /// (`BLAKE3(token)`; the raw token stays with the owner/link and never reaches the relay).
    /// `expiresAt` is Unix ms.
    PublishInvite {
        group: String,
        token_hash: String,
        expires_at: u64,
    },
    /// INVITE-S2 — owner revokes an invite by its token hash (32-byte hex). With
    /// `report_used` (default false, so older apps are unchanged), revoking an invite that was
    /// already redeemed answers `Error` with the relay's "invite already used" message.
    RevokeInvite {
        token_hash: String,
        #[serde(default)]
        report_used: bool,
    },
    /// INVITE-S2 — invitee self-admits by external commit using the RAW invite `token` (hex).
    RedeemInvite {
        group: String,
        token: String,
        name: String,
    },
    /// Apply an owner/admin-signed role grant. The signature was produced by citrate-core's
    /// SignatureCeremony; the daemon VERIFIES it (never signs — Rule 3).
    AssignRole {
        group: String,
        assertion: RoleAssertion,
    },
    /// GC-2: sign a role grant with this member's comms key and send it to the group. Every
    /// member verifies it against the group owner (group context) and its roster.
    GrantRole {
        group: String,
        member: String,
        role: Role,
        #[serde(default)]
        not_after: Option<u64>,
    },
    /// GC-2: hand the group to another member. Owner only; an MLS commit.
    TransferOwnership {
        group: String,
        member: String,
    },
    /// Revoke/demote a subject's role via an owner/admin-signed assertion the daemon verifies.
    RevokeRole {
        group: String,
        assertion: RoleAssertion,
    },
    /// Remove a member (MLS remove + relay atomic offboard).
    Offboard {
        group: String,
        member: String,
    },
    /// Join a group this member was added to on a shared relay (fetch welcome/tree + MLS join).
    JoinGroup {
        group: String,
    },
    /// Flag-A — report whether the networked relay link is currently up. Cheap health query (no group
    /// state); citrate-core uses it so a mid-session relay DROP shows as "degraded", not "healthy".
    RelayStatus,
    /// Join every group this member has a pending Welcome for (the add-by-address path, for a
    /// headless member that is never told the group id). Answers `Joined`.
    JoinPending,
    /// The invitations that wait, oldest first. Joins nothing. Answers `Invitations`.
    ListInvitations,
    /// Join by exactly this invitation (its `id` from the list). The sender and the group on the
    /// list are checked against the encrypted invitation first. `Ok` again if it was joined
    /// already. After an error it is still on the list only if another try can work.
    AcceptInvitation {
        id: String,
    },
    /// Throw this invitation away for good; its sender is told nothing. `Ok` for an unknown id.
    DropInvitation {
        id: String,
    },
    /// Leave a group: the others are asked to take this member out, and everything held of it
    /// here is deleted. The others stop listing and addressing this member; the relay may still
    /// count them as a member of the group. An owner transfers the group first, unless nobody
    /// else is in it; adding by address and removing stay with whoever made the group.
    LeaveGroup {
        group: String,
    },
    /// This daemon's member (wallet) address — the address a human adds to a group. Answers `Whoami`.
    Whoami,
    /// L4-WP05: set this member's own name in a group (an empty name clears it). Signed with the
    /// comms key and sent to the group; every member checks it before applying it.
    SetName {
        group: String,
        name: String,
    },
    /// L4-WP05: set (or with `nick: null` clear) a member's nickname. Owner or admin only, per
    /// the role rules; a refusal answers `Error`.
    SetNick {
        group: String,
        member: String,
        #[serde(default)]
        nick: Option<String>,
    },
}

/// One roster entry: the member address (hex) + role string.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RosterEntry {
    pub address: String,
    pub role: String,
    /// L4-WP05: the member's own name, a nickname and who set it (hex address). Null when unset;
    /// older clients ignore them.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub nick: Option<String>,
    #[serde(default)]
    pub nick_by: Option<String>,
}

/// One group in a listing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupView {
    pub id: String,
    pub name: String,
}

/// One invitation that waits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InvitationView {
    /// SHA-256 (hex) of the group id, the sender's address and the invitation's bytes.
    pub id: String,
    pub group: String,
    /// The sender the relay names (`0x`-prefixed hex). Checked by `AcceptInvitation`, not here.
    pub from: String,
}

/// One decrypted message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MsgView {
    pub sender: String,
    pub body: String,
    /// L4-WP06: the sender's send time (ms since the Unix epoch) from inside the MLS plaintext,
    /// a sender claim; `null` for an unframed message. Absent in an older daemon's answer.
    #[serde(default)]
    pub sent_at_ms: Option<u64>,
    /// L4-WP06: this daemon's wall clock at decrypt (ms since the Unix epoch). Always set by this
    /// daemon; absent in an older daemon's answer.
    #[serde(default)]
    pub received_at_ms: Option<u64>,
}

/// A response to the client. `type` tags the variant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Response {
    Ok,
    GroupCreated {
        id: String,
    },
    Groups {
        groups: Vec<GroupView>,
    },
    /// The welcome material a REMOTE joiner needs (hex); the owner-client ignores it.
    Added {
        member: String,
        welcome: String,
        ratchet_tree: String,
    },
    Messages {
        messages: Vec<MsgView>,
    },
    Roster {
        members: Vec<RosterEntry>,
    },
    /// CONNECT-S1 — the polled claim ciphertexts (hex; opaque). Owner decrypts with the invite key.
    Claims {
        ciphertexts: Vec<String>,
    },
    /// Flag-A — the networked relay-link state (answer to `RelayStatus`). `connected: false` = the
    /// relay is configured but the link is down, so relayed ops will fail until it reconnects.
    RelayStatus {
        connected: bool,
        /// While the link is down: seconds until the daemon redials it (absent when up, or for
        /// the in-process relay).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_in_secs: Option<u64>,
        /// While the link is down: why the last redial or sign-in failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_error: Option<String>,
        /// While the link is down: failed redials in a row.
        #[serde(default, skip_serializing_if = "is_zero")]
        failures: u32,
    },
    /// The groups `JoinPending` just joined (hex ids; empty = nothing was pending).
    Joined {
        groups: Vec<String>,
    },
    /// The invitations that wait, oldest first (empty = none).
    Invitations {
        invitations: Vec<InvitationView>,
    },
    /// The member address (`0x`-prefixed hex) — answer to `Whoami`.
    Whoami {
        address: String,
    },
    Error {
        message: String,
    },
}

/// The bridge role vocabulary (matches the GroupRole DTO on the client).
fn role_str(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Member => "member",
        Role::Partner => "partner",
        Role::Guest => "guest",
        Role::Agent => "agent",
    }
}

fn parse_gid(hex_str: &str) -> Result<GroupId, String> {
    let bytes = hex::decode(hex_str).map_err(|_| format!("bad group id hex: {hex_str}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("group id must be 32 bytes: {hex_str}"))?;
    Ok(GroupId(arr))
}

/// Parse a 32-byte id written as exactly 64 lowercase hex digits. The error does not repeat the
/// input, whose size is the caller's choice.
fn parse_id(s: &str) -> Result<[u8; 32], String> {
    let bad = || "the id must be 64 lowercase hex digits".to_string();
    let plain = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if s.len() != 64 || !s.bytes().all(plain) {
        return Err(bad());
    }
    let mut id = [0u8; 32];
    hex::decode_to_slice(s, &mut id).map_err(|_| bad())?;
    Ok(id)
}

/// Run `op` on a parsed id: `Ok`, or the reason as an `Error`.
fn on_id(id: &str, op: impl FnOnce([u8; 32]) -> Result<(), crate::DaemonError>) -> Response {
    match parse_id(id).and_then(|id| op(id).map_err(|e| e.to_string())) {
        Ok(()) => Response::Ok,
        Err(message) => Response::Error { message },
    }
}

/// Parse a 32-byte token hash from hex (INVITE-S2 / CONNECT-S1 inbox key).
fn parse_token_hash(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|_| format!("bad token hash hex: {hex_str}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("token hash must be 32 bytes: {hex_str}"))
}

fn parse_addr(hex_str: &str) -> Result<WalletAddress, String> {
    let s = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(s).map_err(|_| format!("bad address hex: {hex_str}"))?;
    let arr: [u8; 20] = bytes
        .try_into()
        .map_err(|_| format!("address must be 20 bytes: {hex_str}"))?;
    Ok(WalletAddress(arr))
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Map one request onto the daemon. Never panics — every failure becomes an `Error` response.
pub fn handle_request(daemon: &mut MemberDaemon, req: Request) -> Response {
    // A session the relay's background supervisor redialed gets its KeyPackage republished before
    // the next group op. The status probe is answered from the current state and never waits.
    if !matches!(req, Request::RelayStatus) {
        daemon.ensure_relay();
    }
    match req {
        Request::CreateGroup { name } => match daemon.create_group(name) {
            Ok(gid) => Response::GroupCreated {
                id: hex::encode(gid.0),
            },
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        },
        Request::ListGroups => Response::Groups {
            groups: daemon
                .list_groups()
                .into_iter()
                .map(|(id, name)| GroupView {
                    id: hex::encode(id.0),
                    name,
                })
                .collect(),
        },
        Request::AddMember { group, member } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let addr = match parse_addr(&member) {
                Ok(a) => a,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.add_member(gid, addr) {
                Ok(add) => Response::Added {
                    member: hex::encode(add.member.0),
                    welcome: hex::encode(add.welcome),
                    ratchet_tree: hex::encode(add.ratchet_tree),
                },
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::Send { group, text } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.send(gid, &text) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::Poll { group } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.poll_messages(gid) {
                Ok(msgs) => Response::Messages {
                    messages: msgs
                        .into_iter()
                        .map(|m| MsgView {
                            sender: hex::encode(m.sender.0),
                            body: m.body,
                            sent_at_ms: m.sent_at_ms,
                            received_at_ms: Some(m.received_at_ms),
                        })
                        .collect(),
                },
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::Roster { group } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.roster_names(gid) {
                Ok(rows) => Response::Roster {
                    members: rows
                        .into_iter()
                        .map(|r| RosterEntry {
                            address: hex::encode(r.wallet.0),
                            role: role_str(r.role).to_string(),
                            name: r.name,
                            nick: r.nick,
                            nick_by: r.nick_by.map(|a| hex::encode(a.0)),
                        })
                        .collect(),
                },
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::SubmitClaim {
            token_hash,
            ciphertext,
        } => {
            let th = match hex::decode(&token_hash)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
            {
                Some(t) => t,
                None => {
                    return Response::Error {
                        message: "tokenHash must be 32-byte hex".into(),
                    }
                }
            };
            let ct = match hex::decode(&ciphertext) {
                Ok(c) => c,
                Err(_) => {
                    return Response::Error {
                        message: "ciphertext must be hex".into(),
                    }
                }
            };
            match daemon.submit_claim(th, ct) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::PollClaims { token_hash } => {
            let th = match hex::decode(&token_hash)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
            {
                Some(t) => t,
                None => {
                    return Response::Error {
                        message: "tokenHash must be 32-byte hex".into(),
                    }
                }
            };
            match daemon.poll_claims(th) {
                Ok(cts) => Response::Claims {
                    ciphertexts: cts.into_iter().map(hex::encode).collect(),
                },
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::PublishInvite {
            group,
            token_hash,
            expires_at,
        } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let th = match parse_token_hash(&token_hash) {
                Ok(t) => t,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.publish_invite(gid, th, expires_at) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::RevokeInvite {
            token_hash,
            report_used,
        } => {
            let th = match parse_token_hash(&token_hash) {
                Ok(t) => t,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.revoke_invite(th, report_used) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::RedeemInvite { group, token, name } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let tok = match hex::decode(&token) {
                Ok(t) => t,
                Err(_) => {
                    return Response::Error {
                        message: "token must be hex".into(),
                    }
                }
            };
            match daemon.redeem_invite(gid, tok, name) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::AssignRole { group, assertion } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.assign_role(gid, &assertion) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::GrantRole {
            group,
            member,
            role,
            not_after,
        } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let addr = match parse_addr(&member) {
                Ok(a) => a,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.grant_role(gid, addr, role, not_after) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::TransferOwnership { group, member } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let addr = match parse_addr(&member) {
                Ok(a) => a,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.transfer_ownership(gid, addr) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::RevokeRole { group, assertion } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.revoke_role(gid, &assertion) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::Offboard { group, member } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let addr = match parse_addr(&member) {
                Ok(a) => a,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.offboard(gid, addr) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::JoinGroup { group } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            match daemon.join_group(gid, "") {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        // Flag-A — a pure health query: never touches group/MLS state, never fails (a down link is a
        // valid answer, `connected: false`, not an error).
        Request::RelayStatus => {
            let connected = daemon.relay_connected();
            let link = if connected {
                Default::default()
            } else {
                daemon.relay_link_status()
            };
            Response::RelayStatus {
                connected,
                retry_in_secs: link.retry_in_secs,
                last_error: link.last_error,
                failures: link.failures,
            }
        }
        Request::JoinPending => match daemon.join_pending() {
            Ok(gids) => Response::Joined {
                groups: gids.into_iter().map(|g| hex::encode(g.0)).collect(),
            },
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        },
        Request::ListInvitations => Response::Invitations {
            invitations: daemon
                .list_invitations()
                .into_iter()
                .map(|i| InvitationView {
                    id: hex::encode(i.id),
                    group: hex::encode(i.group.0),
                    from: format!("0x{}", hex::encode(i.from.0)),
                })
                .collect(),
        },
        Request::AcceptInvitation { id } => on_id(&id, |id| daemon.accept_invitation(id)),
        Request::DropInvitation { id } => on_id(&id, |id| daemon.drop_invitation(id)),
        Request::LeaveGroup { group } => on_id(&group, |g| daemon.leave_group(GroupId(g))),
        Request::Whoami => Response::Whoami {
            address: format!("0x{}", hex::encode(daemon.owner().0)),
        },
        Request::SetName { group, name } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let name = Some(name.as_str()).filter(|n| !n.trim().is_empty());
            match daemon.set_name(gid, name) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        Request::SetNick {
            group,
            member,
            nick,
        } => {
            let gid = match parse_gid(&group) {
                Ok(g) => g,
                Err(m) => return Response::Error { message: m },
            };
            let addr = match parse_addr(&member) {
                Ok(a) => a,
                Err(m) => return Response::Error { message: m },
            };
            let nick = nick.as_deref().filter(|n| !n.trim().is_empty());
            match daemon.set_nick(gid, addr, nick) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
    }
}
