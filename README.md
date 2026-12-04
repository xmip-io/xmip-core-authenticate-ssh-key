# xmip-core-authenticate-ssh-key

Authenticate by ssh-key, both sides: a key Xmip holds, presented in SSH public key user authentication, and a presented key's signature over RFC 4252 signed data, verified. A technology of
[xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

It finds the presented key, by its SHA-256 fingerprint, among the
`authorized_keys` lines the node holds, and verifies the SSH signature blob
over the signed session data with it: `ssh-ed25519`, `ecdsa-sha2-nistp256` and
`rsa-sha2-256`. It refuses `ssh-rsa` (SHA-1), `rsa-sha2-512`, the other curves,
certificates and `sk-` keys by name, and it does not rebuild the RFC 4252
signed data: the transport reports exactly what was signed.

What was signed must be RFC 4252 section 7's signed data — the session
identifier, the user, the service, `publickey`, the algorithm and the key
blob — and anything else is refused: a signature over opaque bytes proves
only that the key signed them, once, somewhere. The key blob inside must be
the authorized key's, and the user inside is the user a key narrowed to one
user must name.

The key blobs, the signature check (Ed25519 strictly), the fingerprint and
the signed data are `xmip-core-library-ssh`'s, the one home of SSH this gate,
the ssh-key identifier and the SFTP transport share; what is this gate's is
the `authorized_keys` line, a key narrowed to one user, and the verdict
(ADR-0050).

## A server's check

Xmip's SSH server links no authenticator — identity presentation is not a
transport's (`architecture.toml`) — and is handed the check it asks of a
login (`net::login::Check`). Where a client signed with a key, the server
verifies the signature itself and asks the check whether the key is the
user's; `Verifier::admits(user, key)` is this gate's answer, the same lookup
by fingerprint and the same narrowing to one user as `verify` (ADR-0019,
amendment 2026-11-01).

## Presenting a key

Outward, Xmip presents a key it holds through `SshKeyPresenter`, the
`authenticate::present::Presenter` of this mechanism, in the form
`present::PUBLICKEY`, SSH's `publickey` method (ADR-0019 clause 3 and
ADR-0068, amendments 2026-12-04; the owner, 2026-12-04: *Each
authentication should be in its module aka repo*). The secret a Location
or a Party names is a `key`: OpenSSH's own form, `OPENSSH PRIVATE KEY`,
unencrypted, of `ssh-ed25519`, `ecdsa-sha2-nistp256` or `ssh-rsa`, read by
`ssh::private_key` as each connection is made and held for that one
presentation. The transport frames the request and lays out the signed
data; the presentation says what goes inside, in two steps: the signature
algorithm and the public key, then the signature — RSA's under
`rsa-sha2-256`, never SHA-1. Before it signs, the presentation checks what
it was handed: RFC 4252 section 7's signed data, for its own key, its own
algorithm and the user its identity names, refused otherwise in the words
`verify` refuses a signature with. So a transport can have it sign nothing
else. A secret of another kind, a key it cannot read and an identity that
names no user are refused naming the secret, never its value.

Until 2026-12-04 the SFTP transport read an Ed25519 key from its secret
and signed with it itself (`ssh::private_key::ed25519`), and no other key
type could be presented.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
