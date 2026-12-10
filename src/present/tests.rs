use super::*;
use crate::{AuthorizedKey, Verifier};
use authenticate::Authenticator;
use context::Verified;
use identify::{Presented, evidence};
use ssh::SshWrite;
use ssh::key::{ECDSA_P256, ED25519, RSA};
use std::assert_matches;
use xcore::{Secret, SecretName};

/// The session the far end's key exchange settled.
const SESSION: [u8; 32] = [0x5e; 32];

fn held(kind: SecretKind, value: &str) -> Secret {
    let name = SecretName::new("party-x.ssh").expect("the secret's name should be valid");
    Secret::new(name, kind, value.as_bytes().to_vec()).expect("the value should make a secret")
}

/// What a step says, where it says something.
fn sent(step: Step) -> Vec<u8> {
    match step {
        Step::Send(said) => said.bytes().to_vec(),
        Step::Done => panic!("the presentation ended early"),
    }
}

/// The offer read: its algorithm and its key blob.
fn offered(offer: &[u8]) -> (String, Vec<u8>) {
    let mut reader = codec::cursor::Cursor::new(offer);
    let algorithm =
        ssh::SshRead::text(&mut reader).expect("the offer should open with an algorithm");
    let blob = ssh::SshRead::string(&mut reader).expect("the offer should carry a key blob");
    assert!(reader.is_empty(), "two strings and nothing more");
    (algorithm.to_string(), blob.to_vec())
}

/// One presentation of a key under way: its exchange, the algorithm and
/// key blob it offered, and the signed data a transport lays out for them.
struct Presenting {
    exchange: Box<dyn Exchange>,
    algorithm: String,
    blob: Vec<u8>,
    data: Vec<u8>,
}

/// The presentation of `key` for `user`, its offer made.
fn presenting(key: &PrivateKey, user: &str) -> Presenting {
    let secret = held(SecretKind::Key, &key.written());
    let mut exchange = SshKeyPresenter
        .present(Identity::new(user, &secret), PUBLICKEY, &Channel::clear())
        .expect("the key should be presented");
    let (algorithm, blob) = offered(&sent(
        exchange
            .step(&[])
            .expect("the first step should be the offer"),
    ));
    let data = ssh::userauth::signed_data(&SESSION, user, &algorithm, &blob);
    Presenting {
        exchange,
        algorithm,
        blob,
        data,
    }
}

/// The `authorized_keys` line of `key`.
fn line(key: &PrivateKey) -> String {
    let public = key.public();
    format!(
        "{} {} party-x@example",
        public.algorithm(),
        codec::base64::encode(public.blob())
    )
}

#[test]
fn a_key_of_each_type_signs_in_as_its_user_and_the_inward_side_proves_it() {
    for key_type in [ED25519, ECDSA_P256, RSA] {
        let key = PrivateKey::drawn(key_type);
        let gate = Verifier::from_authorized_keys(&line(&key)).expect("the key's line should read");
        let Presenting {
            mut exchange,
            algorithm,
            blob,
            data,
        } = presenting(&key, "orders");

        let signature = sent(
            exchange
                .step(&data)
                .expect("the signed data should be signed"),
        );
        let presented =
            Presented::passed(mechanism::ssh_key(), key.public().fingerprint().to_string())
                .with_proof(
                    evidence::SSH_KEY_SIGNATURE,
                    codec::base64::encode(&signature),
                )
                .with_proof(evidence::SSH_KEY_SESSION, codec::base64::encode(&data));

        assert_eq!(algorithm, key.algorithm(), "{key_type}");
        assert_eq!(blob, key.public().blob());
        assert_eq!(
            gate.verify(&presented)
                .expect("the inward side should prove the signature"),
            Verified::Proven
        );
        assert!(gate.admits("orders", &blob), "{key_type}");
        assert_matches!(exchange.step(&[]), Ok(Step::Done));
    }
}

/// RFC 8032 section 7.1, TEST 1, and RFC 6979 appendix A.2.5: the public
/// key each offers is the RFC's, laid out as RFC 8709 section 4 and RFC
/// 5656 section 3.1 have it.
#[test]
fn the_key_offered_is_the_known_one_its_secret_holds() {
    let hex = |digits: &str| codec::hex::decode(digits).expect("the digits should be hexadecimal");
    let ed25519 = PrivateKey::ed25519(ed25519_dalek::SigningKey::from_bytes(
        &hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .try_into()
            .expect("the seed should be thirty-two bytes"),
    ));
    let mut known = Vec::new();
    known.string(ED25519.as_bytes()).string(&hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ));
    let p256 = PrivateKey::p256(
        p256::ecdsa::SigningKey::from_slice(&hex(
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        ))
        .expect("the digits should be a P-256 scalar"),
    );
    let mut point = vec![0x04];
    point.extend(hex(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    ));
    point.extend(hex(
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    ));
    let mut known_point = Vec::new();
    known_point
        .string(ECDSA_P256.as_bytes())
        .string(b"nistp256")
        .string(&point);

    for (key, blob) in [(ed25519, known), (p256, known_point)] {
        let Presenting {
            mut exchange,
            algorithm,
            blob: offered,
            data,
        } = presenting(&key, "orders");
        let signature = sent(
            exchange
                .step(&data)
                .expect("the signed data should be signed"),
        );

        assert_eq!(offered, blob, "{algorithm}");
        assert!(
            key.public().verify(&data, &signature).is_ok(),
            "{algorithm}"
        );
        assert_eq!(signature, key.sign(&data), "deterministic: {algorithm}");
    }
}

#[test]
fn it_signs_nothing_but_section_7s_signed_data_for_its_key_algorithm_and_user() {
    let key = PrivateKey::drawn(ED25519);
    let stranger = PrivateKey::drawn(ED25519);
    let refused = |data: &[u8]| {
        let mut exchange = presenting(&key, "orders").exchange;
        exchange
            .step(data)
            .expect_err("data the key should not sign should be refused")
            .message
    };
    let algorithm = key.algorithm();
    let blob = key.public().blob();
    let signed = |user: &str, algorithm: &str, blob: &[u8]| {
        ssh::userauth::signed_data(&SESSION, user, algorithm, blob)
    };

    assert!(refused(b"a challenge").contains("RFC 4252 section 7"));
    let other = refused(&signed("orders", algorithm, stranger.public().blob()));
    assert!(other.contains("not the key that was claimed"), "{other}");
    let sha1 = refused(&signed("orders", "ssh-rsa", blob));
    assert!(sha1.contains("names the algorithm 'ssh-rsa'"), "{sha1}");
    let root = refused(&signed("root", algorithm, blob));
    assert!(root.contains("for the user 'root'"), "{root}");
}

#[test]
fn a_secret_it_cannot_present_is_refused_naming_the_secret_and_never_its_value() {
    let drawn = codec::hex::encode(&codec::random::array::<16>());
    let refusal = |secret: &Secret, user: &str, form: Form| {
        SshKeyPresenter
            .present(Identity::new(user, secret), form, &Channel::protected())
            .err()
            .expect("a secret it cannot present should be refused")
            .message
    };
    let key = held(SecretKind::Key, &PrivateKey::drawn(ED25519).written());

    let password = refusal(&held(SecretKind::Password, &drawn), "orders", PUBLICKEY);
    assert!(
        password.contains("'party-x.ssh' is a password"),
        "{password}"
    );
    let garbled =
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{drawn}\n-----END OPENSSH PRIVATE KEY-----");
    let unread = refusal(&held(SecretKind::Key, &garbled), "orders", PUBLICKEY);
    assert!(unread.contains("the secret 'party-x.ssh'"), "{unread}");
    let nobody = refusal(&key, "", PUBLICKEY);
    assert!(nobody.contains("none is named"), "{nobody}");
    let login = refusal(&key, "orders", Form::new(Frame::Login, ""));
    assert!(login.contains("is not presented in"), "{login}");
    for refused in [password, unread, nobody, login] {
        assert!(!refused.contains(&drawn), "{refused}");
    }
}

#[test]
fn the_presenter_presents_the_mechanism_the_inward_side_verifies() {
    let inward = Verifier::new(Vec::<AuthorizedKey>::new());

    assert_eq!(SshKeyPresenter.mechanism(), inward.mechanism());
    assert_eq!(SshKeyPresenter.forms(), [PUBLICKEY]);
    assert_eq!(PUBLICKEY.frame, Frame::Ssh);
}
