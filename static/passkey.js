"use strict";
// Passkeys (WebAuthn) in the browser: turns the server's JSON options into what navigator.credentials wants (bytes), and
// the result back into JSON (base64url) for the server to check (webauthn.py). Used by the sign-in page and Account > Passkeys.
(() => {
  const toBytes = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(String(s).length / 4) * 4, "=")), (c) => c.charCodeAt(0));
  const toB64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const friendly = (e) => {
    if (e && e.name === "NotAllowedError") return new Error("The passkey request was cancelled or timed out.");
    if (e && e.name === "InvalidStateError") return new Error("This device already has a passkey for your account.");
    if (e && e.name === "SecurityError") return new Error("Passkeys only work on this server's own address over HTTPS.");
    return e instanceof Error ? e : new Error(String(e));
  };
  window.TMPasskey = {
    supported: () => !!(window.PublicKeyCredential && navigator.credentials),
    async create(o) {   // o = webauthn.Passkeys.register_options()
      const pub = { ...o, challenge: toBytes(o.challenge), user: { ...o.user, id: toBytes(o.user.id) },
        excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: toBytes(c.id) })) };
      let c;
      try { c = await navigator.credentials.create({ publicKey: pub }); } catch (e) { throw friendly(e); }
      return { id: c.id, clientDataJSON: toB64u(c.response.clientDataJSON), attestationObject: toB64u(c.response.attestationObject) };
    },
    async get(o) {   // o = webauthn.Passkeys.login_options()
      const pub = { ...o, challenge: toBytes(o.challenge), allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: toBytes(c.id) })) };
      let c;
      try { c = await navigator.credentials.get({ publicKey: pub }); } catch (e) { throw friendly(e); }
      return { id: c.id, clientDataJSON: toB64u(c.response.clientDataJSON), authenticatorData: toB64u(c.response.authenticatorData),
        signature: toB64u(c.response.signature), userHandle: c.response.userHandle ? toB64u(c.response.userHandle) : "" };
    },
  };
})();
