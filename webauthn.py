"""Passkeys (WebAuthn / FIDO2): sign in with Windows Hello, Touch ID, a phone or a security key instead of a password and an
authenticator code. A passkey is phishing-resistant multi-factor on its own - it only works on this server's own address,
and the device checks a PIN, fingerprint or face before it signs - so it replaces both steps.

Only password users have passkeys: people who sign in with Microsoft or another identity provider get MFA from it.
TikManager keeps only each passkey's public key; the private key stays on the person's device or in their password
manager. Signatures are checked with python3-cryptography (the package vault.py already uses); without it (a dev machine)
passkeys are simply off.

What is checked, per the WebAuthn spec (level 2), on every registration and sign-in:
- clientDataJSON: the type, the one-time challenge TikManager issued (5 minutes, used once) and the origin (= public URL);
- authenticatorData: the RP ID hash (= this server's host name), "user present" and "user verified" (PIN / biometric);
- sign-in: the signature over authenticatorData + SHA-256(clientDataJSON) with the stored key, and the signature counter
  (a counter that goes backwards means a cloned authenticator - refused). Attestation (which make of key) isn't required.
"""
import base64
import hashlib
import json
import secrets
import struct
import threading
import time
from urllib.parse import urlparse

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
except ImportError:   # dev machines without the package: passkeys are off
    ec = None

ES256, EDDSA, RS256 = -7, -8, -257
ALGS = [ES256, EDDSA, RS256]
CHALLENGE_SECONDS = 300
FLAG_UP, FLAG_UV, FLAG_AT = 0x01, 0x04, 0x40


class PasskeyError(Exception):
    pass


def available() -> bool:
    return ec is not None


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s) -> bytes:
    s = str(s or "")
    if len(s) > 20000 or not all(c.isalnum() or c in "-_=" for c in s):
        raise PasskeyError("Malformed passkey data.")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# --- CBOR (RFC 8949): just what attestation objects and COSE keys use -----------------------------------------------------
def cbor_decode(data: bytes, pos=0, depth=0):
    """-> (value, next position). Integers, byte / text strings, arrays, maps, true / false / null; nothing else."""
    if depth > 8 or pos >= len(data):
        raise PasskeyError("Malformed passkey data.")
    head = data[pos]
    major, info = head >> 5, head & 0x1F
    pos += 1
    if info < 24:
        arg = info
    elif info in (24, 25, 26, 27):
        n = 1 << (info - 24)
        if pos + n > len(data):
            raise PasskeyError("Malformed passkey data.")
        arg = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        raise PasskeyError("Malformed passkey data.")   # indefinite lengths / reserved: not used by WebAuthn
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if pos + arg > len(data):
            raise PasskeyError("Malformed passkey data.")
        raw = data[pos:pos + arg]
        return (bytes(raw) if major == 2 else raw.decode("utf-8")), pos + arg
    if major == 4:
        out = []
        for _ in range(min(arg, 64)):
            v, pos = cbor_decode(data, pos, depth + 1)
            out.append(v)
        return out, pos
    if major == 5:
        out = {}
        for _ in range(min(arg, 64)):
            k, pos = cbor_decode(data, pos, depth + 1)
            v, pos = cbor_decode(data, pos, depth + 1)
            out[k] = v
        return out, pos
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], pos
    raise PasskeyError("Malformed passkey data.")


def cose_to_key(cose: dict):
    """A COSE public key -> (cryptography public key, alg). Only ES256 (P-256), EdDSA (Ed25519) and RS256."""
    alg = cose.get(3)
    try:
        if cose.get(1) == 2 and alg == ES256 and cose.get(-1) == 1:
            x, y = cose[-2], cose[-3]
            if len(x) != 32 or len(y) != 32:
                raise PasskeyError("Unsupported passkey.")
            return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key(), alg
        if cose.get(1) == 1 and alg == EDDSA and cose.get(-1) == 6:
            return ed25519.Ed25519PublicKey.from_public_bytes(cose[-2]), alg
        if cose.get(1) == 3 and alg == RS256:
            n, e = int.from_bytes(cose[-1], "big"), int.from_bytes(cose[-2], "big")
            if n.bit_length() < 2048:
                raise PasskeyError("That passkey's RSA key is too short.")
            return rsa.RSAPublicNumbers(e, n).public_key(), alg
    except (KeyError, TypeError, ValueError):
        raise PasskeyError("Unsupported passkey.") from None
    raise PasskeyError("This passkey uses a signature type TikManager doesn't support (it supports ES256, EdDSA and RS256).")


def key_to_text(key) -> str:
    return base64.b64encode(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def verify_sig(public_key_text: str, alg: int, sig: bytes, data: bytes) -> bool:
    key = serialization.load_der_public_key(base64.b64decode(public_key_text))
    try:
        if alg == ES256 and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        elif alg == EDDSA and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, data)
        elif alg == RS256 and isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
    except (InvalidSignature, ValueError):
        return False
    return True


def parse_auth_data(ad: bytes) -> dict:
    if len(ad) < 37:
        raise PasskeyError("Malformed passkey data.")
    out = {"rp_hash": ad[:32], "flags": ad[32], "count": struct.unpack(">I", ad[33:37])[0]}
    if out["flags"] & FLAG_AT:
        if len(ad) < 55:
            raise PasskeyError("Malformed passkey data.")
        out["aaguid"] = ad[37:53].hex()
        n = struct.unpack(">H", ad[53:55])[0]
        if n > 1023 or len(ad) < 55 + n:
            raise PasskeyError("Malformed passkey data.")
        out["cred_id"] = ad[55:55 + n]
        out["cose"], _ = cbor_decode(ad, 55 + n)
    return out


class Passkeys:
    def __init__(self, db, public_url, rp_name="TikManager"):
        self.db = db
        self.origin = public_url.rstrip("/")
        self.rp_id = urlparse(self.origin).hostname or "localhost"
        self.rp_name = rp_name
        self.challenges = {}   # challenge (b64url) -> {"kind", "user_id", "until"}
        self.lock = threading.Lock()

    # --- challenges: random, one use, 5 minutes ----------------------------------------------------------------------
    def _challenge(self, kind, user_id=None) -> str:
        c = b64u(secrets.token_bytes(32))
        with self.lock:
            t = time.time()
            for k in [k for k, v in self.challenges.items() if v["until"] < t]:
                del self.challenges[k]
            if len(self.challenges) > 5000:   # someone asking for challenges in a loop: drop the oldest
                for k in sorted(self.challenges, key=lambda k: self.challenges[k]["until"])[:1000]:
                    del self.challenges[k]
            self.challenges[c] = {"kind": kind, "user_id": user_id, "until": t + CHALLENGE_SECONDS}
        return c

    def _client_data(self, raw: bytes, kind: str, user_id=None) -> dict:
        try:
            cd = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise PasskeyError("Malformed passkey data.") from None
        if cd.get("type") != ("webauthn.create" if kind == "register" else "webauthn.get"):
            raise PasskeyError("Malformed passkey data.")
        with self.lock:
            ch = self.challenges.pop(str(cd.get("challenge") or ""), None)   # used once, whatever happens next
        if not ch or ch["until"] < time.time() or ch["kind"] != kind or (kind == "register" and ch["user_id"] != user_id):
            raise PasskeyError("That request expired - try again.")
        if str(cd.get("origin") or "").rstrip("/") != self.origin or cd.get("crossOrigin"):
            raise PasskeyError(f"The passkey was used from {cd.get('origin')}, not {self.origin}.")
        return cd

    def _check_flags(self, ad: dict):
        if ad["rp_hash"] != hashlib.sha256(self.rp_id.encode()).digest():
            raise PasskeyError("That passkey belongs to a different site.")
        if not ad["flags"] & FLAG_UP or not ad["flags"] & FLAG_UV:
            raise PasskeyError("The passkey didn't check your PIN, fingerprint or face - TikManager needs that.")

    # --- adding one (signed in) --------------------------------------------------------------------------------------
    def register_options(self, user) -> dict:
        have = self.db.q("SELECT cred_id FROM passkeys WHERE user_id=?", (user["id"],))
        return {"challenge": self._challenge("register", user["id"]),
                "rp": {"id": self.rp_id, "name": self.rp_name},
                "user": {"id": b64u(hashlib.sha256(f"tikmanager-user:{user['id']}:{user['created_at']}".encode()).digest()),
                         "name": user["email"], "displayName": user["name"] or user["email"]},
                "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in ALGS],
                "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True, "userVerification": "required"},
                "excludeCredentials": [{"type": "public-key", "id": h["cred_id"]} for h in have],
                "attestation": "none", "timeout": CHALLENGE_SECONDS * 1000}

    def register(self, user, b: dict) -> dict:
        if not available():
            raise PasskeyError("Passkeys need python3-cryptography on this server.")
        self._client_data(unb64u(b.get("clientDataJSON")), "register", user["id"])
        att, _ = cbor_decode(unb64u(b.get("attestationObject")))
        if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes):
            raise PasskeyError("Malformed passkey data.")
        ad = parse_auth_data(att["authData"])
        self._check_flags(ad)
        if "cred_id" not in ad or not isinstance(ad["cose"], dict):
            raise PasskeyError("Malformed passkey data.")
        key, alg = cose_to_key(ad["cose"])
        cred = b64u(ad["cred_id"])
        if self.db.one("SELECT 1 FROM passkeys WHERE cred_id=?", (cred,)):
            raise PasskeyError("That passkey is already added.")
        name = str(b.get("name") or "").strip()[:60] or "Passkey"
        pid = self.db.run("INSERT INTO passkeys (user_id, cred_id, public_key, alg, sign_count, name, aaguid, created_at) VALUES (?,?,?,?,?,?,?,?)",
                          (user["id"], cred, key_to_text(key), alg, ad["count"], name, ad.get("aaguid"), time.time()))
        return {"id": pid, "name": name}

    # --- signing in with one (no password) -----------------------------------------------------------------------------
    def login_options(self) -> dict:
        return {"challenge": self._challenge("login"), "rpId": self.rp_id, "userVerification": "required",
                "allowCredentials": [], "timeout": CHALLENGE_SECONDS * 1000}

    def login(self, b: dict) -> dict:
        """Check a sign-in -> the passkey row (with user_id). Raises PasskeyError for anything wrong."""
        if not available():
            raise PasskeyError("Passkeys need python3-cryptography on this server.")
        raw_cd = unb64u(b.get("clientDataJSON"))
        self._client_data(raw_cd, "login")
        pk = self.db.one("SELECT * FROM passkeys WHERE cred_id=?", (str(b.get("id") or ""),))
        if not pk:
            raise PasskeyError("TikManager doesn't know that passkey - it may have been removed. Sign in with your password.")
        raw_ad = unb64u(b.get("authenticatorData"))
        ad = parse_auth_data(raw_ad)
        self._check_flags(ad)
        if not verify_sig(pk["public_key"], pk["alg"], unb64u(b.get("signature")), raw_ad + hashlib.sha256(raw_cd).digest()):
            raise PasskeyError("The passkey's signature didn't check out.")
        if (ad["count"] or pk["sign_count"]) and ad["count"] <= pk["sign_count"]:
            raise PasskeyError("This passkey's counter went backwards - it may have been copied. Sign in with your password and remove it.")
        self.db.run("UPDATE passkeys SET sign_count=?, last_used=? WHERE id=?", (ad["count"], time.time(), pk["id"]))
        return pk

    # --- the person's own list ------------------------------------------------------------------------------------------
    def list(self, user_id) -> list:
        return self.db.q("SELECT id, name, created_at, last_used FROM passkeys WHERE user_id=? ORDER BY created_at", (user_id,))

    def remove(self, user_id, pid) -> dict:
        row = self.db.one("SELECT id, name FROM passkeys WHERE id=? AND user_id=?", (int(pid or 0), user_id))
        if not row:
            raise PasskeyError("That passkey isn't one of yours.")
        self.db.run("DELETE FROM passkeys WHERE id=?", (row["id"],))
        return row

    def remove_all(self, user_id) -> int:
        n = len(self.list(user_id))
        self.db.run("DELETE FROM passkeys WHERE user_id=?", (user_id,))
        return n
