"""An OpenSSH user certificate, built here and signed by somebody else.

WHY THIS EXISTS
    ssh-keygen can only sign with a key it can read. When the authority's key
    is kept in a KMS (app/sshca.py, `where = "awskms"`) nothing here can read
    it, by design: the service signs bytes it is given and hands back a
    signature. So the certificate is assembled here, the KMS signs it, and the
    signature is put in its place. The format is PROTOCOL.certkeys in the
    OpenSSH source; everything below is a field of it, in its order.

WHAT IS CHECKED, ALWAYS
    `verify()` reads the finished certificate back with `cryptography`, which
    parses it independently of the code that wrote it, and refuses it unless
    it says what was asked: one login name, this session's key, the
    identity, no longer than the validity, no extension beyond the five
    ssh-keygen gives, and a signature by the authority the hosts trust. A
    critical option is allowed: it only narrows what the certificate opens.
    It runs on certificates Vault signs too: a role configured more loosely
    than EnvMap asked for must not quietly widen what a session may do.
"""
from __future__ import annotations

import base64
import secrets
import struct
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# What ssh-keygen gives a user certificate when no -O is passed. A session
# signed elsewhere must be able to do exactly what one signed here could.
EXTENSIONS = ("permit-X11-forwarding", "permit-agent-forwarding",
              "permit-port-forwarding", "permit-pty", "permit-user-rc")
USER = 1


class CertError(ValueError):
    """Said in words to whoever is connecting or configuring."""


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _mpint(n: int) -> bytes:
    if n == 0:
        return _s(b"")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:                     # a positive number keeps its sign
        raw = b"\x00" + raw
    return _s(raw)


def _read_s(blob: bytes, at: int) -> tuple[bytes, int]:
    (n,) = struct.unpack(">I", blob[at:at + 4])
    return blob[at + 4:at + 4 + n], at + 4 + n


def public_line(key) -> str:
    """`<type> <base64>` for a cryptography public key."""
    return key.public_bytes(serialization.Encoding.OpenSSH,
                            serialization.PublicFormat.OpenSSH).decode()


def blob_of(line: str) -> bytes:
    parts = (line or "").split()
    if len(parts) < 2:
        raise CertError("that is not an OpenSSH public key line")
    return base64.b64decode(parts[1])


def from_der(der: bytes):
    """A public key as a KMS hands it over (DER SubjectPublicKeyInfo)."""
    return serialization.load_der_public_key(der)


def algorithm(ca_key) -> tuple[str, str]:
    """(the SSH signature name, the KMS SigningAlgorithm) for an authority key.

    RSA signs as rsa-sha2-512: the bare `ssh-rsa` (SHA-1) is refused by every
    OpenSSH since 8.8, so a certificate signed with it would open nothing."""
    if isinstance(ca_key, ec.EllipticCurvePublicKey):
        name = ca_key.curve.name
        if name == "secp256r1":
            return "ecdsa-sha2-nistp256", "ECDSA_SHA_256"
        if name == "secp384r1":
            return "ecdsa-sha2-nistp384", "ECDSA_SHA_384"
        if name == "secp521r1":
            return "ecdsa-sha2-nistp521", "ECDSA_SHA_512"
        raise CertError(f"an elliptic-curve key on {name} cannot sign an SSH certificate")
    if isinstance(ca_key, rsa.RSAPublicKey):
        if ca_key.key_size < 2048:
            raise CertError("an RSA authority key must be at least 2048 bits")
        return "rsa-sha2-512", "RSASSA_PKCS1_V1_5_SHA_512"
    raise CertError("the authority key must be an elliptic-curve (P-256, P-384, "
                    "P-521) or RSA key")


def to_be_signed(session_pub: str, ca_key, principal: str, identity: str,
                 minutes: int, backdate: int = 60,
                 now: float | None = None) -> bytes:
    """Every byte of the certificate before its signature."""
    key = blob_of(session_pub)
    ktype, rest_at = _read_s(key, 0)
    now = int(now if now is not None else time.time())
    out = _s(ktype + b"-cert-v01@openssh.com")
    out += _s(secrets.token_bytes(32))                 # nonce
    out += key[rest_at:]                               # the key's own fields
    out += struct.pack(">Q", secrets.randbits(63))     # serial
    out += struct.pack(">I", USER)
    out += _s(identity.encode())
    out += _s(_s(principal.encode()))
    out += struct.pack(">Q", now - backdate)
    out += struct.pack(">Q", now + int(minutes) * 60)
    out += _s(b"")                                     # critical options
    out += _s(b"".join(_s(n.encode()) + _s(b"") for n in sorted(EXTENSIONS)))
    out += _s(b"")                                     # reserved
    out += _s(blob_of(public_line(ca_key)))            # who signs it
    return out


def signature_blob(ca_key, raw_sig: bytes) -> bytes:
    """A signature as the KMS returns it, in SSH's own shape."""
    name, _ = algorithm(ca_key)
    if name.startswith("ecdsa"):
        r, s = decode_dss_signature(raw_sig)
        return _s(name.encode()) + _s(_mpint(r) + _mpint(s))
    return _s(name.encode()) + _s(raw_sig)


def assemble(tbs: bytes, ca_key, raw_sig: bytes, comment: str = "envmap-session") -> str:
    """The certificate file's one line."""
    ktype, _ = _read_s(tbs, 0)
    cert = tbs + _s(signature_blob(ca_key, raw_sig))
    return f"{ktype.decode()} {base64.b64encode(cert).decode()} {comment}\n"


def verify(cert_line: str, session_pub: str, ca_public: str, principal: str,
           identity: str, minutes: int) -> None:
    """Refuse a certificate that does not say exactly what was asked."""
    try:
        cert = serialization.load_ssh_public_identity(cert_line.strip().encode())
    except Exception as e:                                  # noqa: BLE001
        raise CertError(f"what came back is not an SSH certificate: {e}") from e
    if not isinstance(cert, serialization.SSHCertificate):
        raise CertError("what came back is a key, not a certificate")
    if cert.type != serialization.SSHCertificateType.USER:
        raise CertError("the certificate is not a user certificate")
    if [p.decode(errors="replace") for p in cert.valid_principals] != [principal]:
        raise CertError(
            "the certificate is for the wrong accounts "
            f"({', '.join(p.decode(errors='replace') for p in cert.valid_principals) or 'every account'}),"
            f" not only {principal}")
    if public_line(cert.public_key()).split()[:2] != session_pub.split()[:2]:
        raise CertError("the certificate is for another key than this session's")
    if cert.key_id.decode(errors="replace") != identity:
        raise CertError(
            f"the certificate names {cert.key_id.decode(errors='replace')!r} "
            f"instead of {identity!r}, so the host's log would not say who it was")
    now = time.time()
    if cert.valid_before > now + int(minutes) * 60 + 120:
        raise CertError("the certificate is valid for longer than EnvMap asked")
    if cert.valid_before < now:
        raise CertError("the certificate has already expired: check the clocks")
    extra = {k.decode(errors="replace") for k in cert.extensions} - set(EXTENSIONS)
    if extra:
        raise CertError(f"the certificate grants extensions EnvMap did not ask for: "
                        f"{', '.join(sorted(extra))}")
    # A critical option only ever narrows a certificate (force-command,
    # source-address), so one a service adds is allowed.
    if public_line(cert.signature_key()).split()[:2] != ca_public.split()[:2]:
        raise CertError("the certificate is signed by another authority than "
                        "the one the hosts were given")
    try:
        cert.verify_cert_signature()
    except (InvalidSignature, Exception) as e:              # noqa: BLE001
        raise CertError(f"the certificate's signature does not verify: {e}") from e
