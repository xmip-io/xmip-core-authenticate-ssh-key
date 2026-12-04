//! The outward side: a key Xmip holds, presented in SSH public key user
//! authentication (RFC 4252 section 7; ADR-0019 clause 3, amendment
//! 2026-12-04), in this module, which checks one inward.
//!
//! The transport frames the request and lays out the signed data; what
//! goes inside is this module's, in two steps: the signature algorithm and
//! the public key first ([`PrivateKey::offer`]), then the signature over
//! the signed data the transport hands back. That data is checked before
//! anything is signed — RFC 4252 section 7's shape, this key, this
//! algorithm, this identity's user — so the key signs nothing else for a
//! transport, refused in the words the inward side refuses a signature
//! with. The secret is read by `xmip-core-library-ssh`
//! (`ssh::private_key`): OpenSSH's own form, unencrypted, Ed25519, ECDSA on
//! nistp256 or RSA, which signs under `rsa-sha2-256`. It is held for the one
//! presentation, and no refusal says it.

use authenticate::AuthenticateError;
use authenticate::mechanism;
use authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step, unpresented,
};
use ssh::private_key::PrivateKey;
use xcore::{Mechanism, SecretKind};

/// SSH public key user authentication: the algorithm and the public key
/// offered, then the signature over the signed data laid out for them.
pub const PUBLICKEY: Form = Form::new(Frame::Ssh, ssh::userauth::PUBLICKEY);

/// The key a Location's or a Party's `key` secret holds, presented.
#[derive(Clone, Copy, Debug, Default)]
pub struct SshKeyPresenter;

impl Presenter for SshKeyPresenter {
    fn mechanism(&self) -> Mechanism {
        mechanism::ssh_key()
    }

    fn forms(&self) -> &'static [Form] {
        &[PUBLICKEY]
    }

    /// The channel is not this mechanism's to judge: what it signs opens
    /// with the session identifier, so a signature holds on that session
    /// alone.
    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != PUBLICKEY {
            return Err(unpresented(&self.mechanism(), form));
        }
        let pem = identity.held(SecretKind::Key, "ssh-key")?;
        let name = identity.secret.name();
        if identity.value.is_empty() {
            return Err(AuthenticateError::new(format!(
                "the key '{name}' signs in as a user, and none is named"
            )));
        }
        let key = PrivateKey::read(pem).map_err(|refused| {
            AuthenticateError::new(format!("the secret '{name}': {}", refused.message))
        })?;
        Ok(Box::new(Signing {
            user: identity.value.to_string(),
            key,
            next: Next::Offer,
        }))
    }
}

/// What a presentation says next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    Offer,
    Sign,
    Done,
}

/// One presentation: the offer, then one signature, then nothing.
struct Signing {
    user: String,
    key: PrivateKey,
    next: Next,
}

impl Signing {
    /// The signature over `data`, where it is the signed data of section 7
    /// for this key, its algorithm and the identity's user.
    fn signature(&self, data: &[u8]) -> Result<Vec<u8>, AuthenticateError> {
        let signed = crate::signed(data)?;
        crate::of_key(&signed, self.key.public().blob())?;
        if signed.algorithm != self.key.algorithm() {
            return Err(AuthenticateError::new(format!(
                "the signed data names the algorithm '{}', and the key signs under {}",
                signed.algorithm,
                self.key.algorithm()
            )));
        }
        if signed.user != self.user {
            return Err(AuthenticateError::new(format!(
                "the signed data is for the user '{}', and the key is presented for '{}'",
                signed.user, self.user
            )));
        }
        Ok(self.key.sign(data))
    }
}

impl Exchange for Signing {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        let said = match self.next {
            Next::Offer => self.key.offer(),
            Next::Sign => self.signature(challenge)?,
            Next::Done => return Ok(Step::Done),
        };
        self.next = if self.next == Next::Offer {
            Next::Sign
        } else {
            Next::Done
        };
        Ok(Step::Send(Said::new(said)))
    }
}

#[cfg(test)]
mod tests;
