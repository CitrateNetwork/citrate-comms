//! L9-WP09 part 2a: `TakeKeyPackage` may name the ciphersuite. A request without one is the same
//! bytes on the wire as before, so old relays and old clients interoperate unchanged.

use comms_proto::{canonical, WalletAddress};
use comms_wire::frames::ClientFrame;
use serde::Serialize;

/// The frame as it was before the field existed.
#[derive(Serialize)]
enum OldClientFrame {
    #[allow(dead_code)]
    Challenge,
    #[allow(dead_code)]
    Authenticate,
    #[allow(dead_code)]
    PublishKeyPackage,
    TakeKeyPackage {
        wallet: WalletAddress,
    },
}

const W: WalletAddress = WalletAddress([0x42; 20]);

#[test]
fn a_classic_take_is_byte_identical_to_the_old_frame() {
    let new = canonical::to_vec(&ClientFrame::TakeKeyPackage {
        wallet: W,
        suite: None,
    })
    .unwrap();
    let old = canonical::to_vec(&OldClientFrame::TakeKeyPackage { wallet: W }).unwrap();
    assert_eq!(new, old);
}

#[test]
fn an_old_frame_decodes_as_a_classic_take() {
    let old = canonical::to_vec(&OldClientFrame::TakeKeyPackage { wallet: W }).unwrap();
    match canonical::from_slice::<ClientFrame>(&old).unwrap() {
        ClientFrame::TakeKeyPackage { wallet, suite } => {
            assert_eq!(wallet, W);
            assert_eq!(suite, None);
        }
        other => panic!("decoded as {other:?}"),
    }
}

#[test]
fn a_pq_take_round_trips() {
    let f = ClientFrame::TakeKeyPackage {
        wallet: W,
        suite: Some(0x004E),
    };
    let bytes = canonical::to_vec(&f).unwrap();
    match canonical::from_slice::<ClientFrame>(&bytes).unwrap() {
        ClientFrame::TakeKeyPackage { suite, .. } => assert_eq!(suite, Some(0x004E)),
        other => panic!("decoded as {other:?}"),
    }
}
