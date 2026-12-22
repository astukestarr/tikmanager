"use strict";
// Sign-in: Microsoft for the MSP's own staff; email + password + authenticator code for client users. Also drives the invite page.
const $ = (id) => document.getElementById(id);
let ticket = null;
// Arrived from a link to a page (its #... survives the redirect here): app.js opens it once signed in, also after Microsoft / SSO
try { if (location.hash.length > 1 && location.pathname === "/login") sessionStorage.setItem("tm.next", location.hash); } catch { /* private window */ }

function status(text, kind) { $("status").textContent = text; $("status").className = `status ${kind || ""}`; }
function show(step) { for (const s of ["stepStart", "stepVerify", "stepEnroll", "stepPassword"]) if ($(s)) $(s).classList.toggle("hidden", s !== step); }

async function post(path, data) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}

async function afterPassword(res) {
  ticket = res.ticket;
  if (res.mfa === "verify") { show("stepVerify"); $("code").focus(); return; }
  const e = await post("/api/login/mfa", { ticket, want_secret: true });
  $("secret").textContent = e.secret.replace(/(.{4})/g, "$1 ").trim();
  $("uri").href = e.uri;
  const svg = window.tmQrSvg && e.uri ? window.tmQrSvg(e.uri) : null;   // scannable QR; the key above is the fallback
  if ($("qr")) $("qr").innerHTML = svg || "";
  show("stepEnroll");
  $("enrollCode").focus();
}

async function finish(code) {
  await post("/api/login/mfa", { ticket, code });
  location.href = "/";
}

function bind(form, fn) {
  if (!$(form)) return;
  $(form).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    status("");
    const btn = $(form).querySelector("button[type=submit]");
    btn.disabled = true;
    try { await fn(); } catch (err) { status(err.message, "err"); } finally { btn.disabled = false; }
  });
}

bind("pwForm", async () => afterPassword(await post("/api/login", { email: $("email").value, password: $("password").value })));
bind("codeForm", async () => finish($("code").value));
bind("enrollForm", async () => finish($("enrollCode").value));

// invite page: set a password, then set up MFA
const inviteToken = location.pathname.startsWith("/invite/") ? location.pathname.split("/")[2] : null;
if (inviteToken) {
  fetch(`/api/invite?token=${encodeURIComponent(inviteToken)}`).then((r) => r.json().then((b) => ({ r, b }))).then(({ r, b }) => {
    if (!r.ok) { status(b.error, "err"); $("stepPassword").classList.add("hidden"); return; }
    $("inviteEmail").textContent = b.email;
    $("name").value = b.name || "";
  });
  bind("setForm", async () => {
    if ($("newPassword").value !== $("newPassword2").value) throw new Error("The two passwords don't match.");
    afterPassword(await post("/api/invite", { token: inviteToken, name: $("name").value, password: $("newPassword").value }));
  });
} else {
  fetch("/api/login/options").then((r) => r.json()).then((o) => {
    $("ms").classList.toggle("hidden", !o.entra);
    if ($("oidc")) { $("oidc").classList.toggle("hidden", !o.oidc); if (o.oidc && o.oidc_label) $("oidc").textContent = `Sign in with ${o.oidc_label}`; }
    $("dev").classList.toggle("hidden", !o.dev);
    $("or").textContent = o.entra || o.oidc || o.dev ? "Clients: sign in with your email" : "Sign in with your email";
    $("passkey").classList.toggle("hidden", !(o.passkeys && window.TMPasskey && TMPasskey.supported()));
  });
  // a passkey (added under Account > Passkeys) replaces the password and the authenticator code
  $("passkey").addEventListener("click", async (ev) => {
    status("");
    ev.target.disabled = true;
    try {
      const cred = await TMPasskey.get(await post("/api/login/passkey/options", {}));
      await post("/api/login/passkey", cred);
      location.href = "/";
    } catch (e) { status(e.message, "err"); } finally { ev.target.disabled = false; }
  });
  $("ms").addEventListener("click", () => { location.href = "/auth/login?provider=microsoft"; });
  $("oidc")?.addEventListener("click", () => { location.href = "/auth/login?provider=oidc"; });
  $("dev").addEventListener("click", async () => { try { await post("/api/login/dev", {}); location.href = "/"; } catch (e) { status(e.message, "err"); } });
}
