"""TikManager settings, from environment variables or a .env file (/etc/tikmanager/tikmanager.env in production).

Secrets never go in the database: the master key file (TM_KEY_FILE) is read at startup and used to derive per-router
API passwords, so a copy of the database alone gives nobody access to any router.
"""
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load_env(path: Path):
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            v = re.split(r"\s+#", v, maxsplit=1)[0]   # "KEY=value   # comment"
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env(Path(os.environ.get("TM_ENV_FILE", "/etc/tikmanager/tikmanager.env")))
load_env(ROOT / ".env")


def env(name, default=""):
    return os.environ.get(name, default).strip()


@dataclass
class Settings:
    host: str = field(default_factory=lambda: env("TM_HOST", "127.0.0.1"))   # behind Caddy: never 0.0.0.0
    port: int = field(default_factory=lambda: int(env("TM_PORT", "8800")))
    public_url: str = field(default_factory=lambda: env("TM_PUBLIC_URL", "http://localhost:8800").rstrip("/"))
    data_dir: Path = field(default_factory=lambda: Path(env("TM_DATA", str(ROOT / "data"))))
    key_file: Path = field(default_factory=lambda: Path(env("TM_KEY_FILE", str(ROOT / "data" / "master.key"))))
    dev: bool = field(default_factory=lambda: env("TM_DEV", "").lower() in ("1", "true", "yes"))   # simulated routers
    trusted_proxy: str = field(default_factory=lambda: env("TM_TRUSTED_PROXY", "127.0.0.1"))   # only trust X-Forwarded-For from Caddy
    # tech sign-in (Microsoft Entra, single tenant) - these, the staff domains / admins, the WireGuard address and the
    # latency target are defaults: Admin > Settings (appsettings.py) overrides them
    entra_tenant_id: str = field(default_factory=lambda: env("ENTRA_TENANT_ID"))
    entra_client_id: str = field(default_factory=lambda: env("ENTRA_CLIENT_ID"))
    entra_client_secret: str = field(default_factory=lambda: env("ENTRA_CLIENT_SECRET"))
    # whether client (customer) users may sign in with Microsoft, and how:
    #   off   - only the MSP's own staff use Microsoft; clients use password + TOTP (default, unchanged behaviour)
    #   guest - client users are guests in the MSP's own tenant; they sign in THROUGH it (the MSP's Conditional Access
    #           and access reviews govern them). Single-tenant app is fine.
    #   multi - client users sign in from THEIR OWN Microsoft tenant. Needs the app registration set to multi-tenant.
    client_ms_mode: str = field(default_factory=lambda: env("TM_CLIENT_MS_MODE", "off"))
    # Generic OIDC sign-in (any standards-compliant IdP: Pocket ID, Authentik, Keycloak, Okta, Google...), alongside
    # Microsoft. Blank issuer = off. client_oidc_mode (off/on) is whether client users may sign in with OIDC.
    oidc_issuer: str = field(default_factory=lambda: env("OIDC_ISSUER"))
    oidc_client_id: str = field(default_factory=lambda: env("OIDC_CLIENT_ID"))
    oidc_client_secret: str = field(default_factory=lambda: env("OIDC_CLIENT_SECRET"))
    oidc_scopes: str = field(default_factory=lambda: env("OIDC_SCOPES", "openid profile email"))
    oidc_label: str = field(default_factory=lambda: env("OIDC_LABEL", "Single sign-on"))
    client_oidc_mode: str = field(default_factory=lambda: env("TM_CLIENT_OIDC_MODE", "off"))
    tech_admins: str = field(default_factory=lambda: env("TM_TECH_ADMINS"))    # comma-separated emails who are admins
    tech_domains: str = field(default_factory=lambda: env("TM_TECH_DOMAINS"))  # e.g. example.com - who may sign in as a tech
    # WireGuard
    wg_interface: str = field(default_factory=lambda: env("WG_INTERFACE", "wg0"))
    wg_endpoint: str = field(default_factory=lambda: env("WG_ENDPOINT"))   # default: the public address's host, port 51820
    wg_port: int = field(default_factory=lambda: int(env("WG_PORT", "51820") or 51820))   # the server's WireGuard port (changed on Admin > Settings)
    wg_server_ip: str = field(default_factory=lambda: env("WG_SERVER_IP", "10.77.0.1"))
    wg_network: str = field(default_factory=lambda: env("WG_NETWORK", "10.77.0.0/16"))
    wg_server_pubkey: str = field(default_factory=lambda: env("WG_SERVER_PUBKEY"))
    # Direct / overlay connectivity (no WireGuard): the controller's address as a "direct" router reaches it (e.g. this
    # server's Netbird/Tailscale IP). Used to source-lock a direct router's API user + web service. Blank = direct mode off.
    direct_controller_ip: str = field(default_factory=lambda: env("DIRECT_CONTROLLER_IP"))
    syslog_port: int = field(default_factory=lambda: int(env("TM_SYSLOG_PORT", "5514")))
    # Which RouterOS log topics each router forwards to TikManager (the Logs page). On a busy router "info" is a firehose
    # (every firewall log=yes hit, DHCP, etc.) and can be megabits a second up the tunnel, so the default forwards only
    # warning/error/critical. Add "info" here, or per router on its Logs tab, to forward everything. Set at adoption and
    # re-appliable live.
    syslog_topics: str = field(default_factory=lambda: env("TM_SYSLOG_TOPICS", "warning,error,critical"))
    # where new versions come from (GitHub owner/repo) - root-owned settings file only, never the web pages, because the
    # root updater installs whatever this points at
    update_repo: str = field(default_factory=lambda: env("TM_UPDATE_REPO", "astukestarr/tikmanager"))
    mods_repo: str = field(default_factory=lambda: env("TM_MODS_REPO", "astukestarr/tikmanager-mods"))   # community look-and-feel mod library (modlib.py)
    update_check: bool = field(default_factory=lambda: env("TM_UPDATE_CHECK", "1").lower() not in ("0", "false", "no"))
    observatory: str = field(default_factory=lambda: env("TM_OBSERVATORY", "1"))
    winbox_ports: str = field(default_factory=lambda: env("TM_WINBOX_PORTS", "40000-40049"))   # Winbox relay port pool (winbox.py)   # weekly Mozilla Observatory scan of the public URL
    # one-time first-run link (/setup/<token>), written by the installer; dead once an admin account exists
    setup_token: str = field(default_factory=lambda: env("TM_SETUP_TOKEN"))
    ping_target: str = field(default_factory=lambda: env("TM_PING_TARGET", "1.1.1.1"))
    # site-to-site VPNs built and managed by TikManager (vpn.py): turned off until they've been tested further. Off = no
    # menu, no way to create / change / apply / remove one, no background checks; tunnels already on routers keep running
    # untouched and show read-only under Existing VPNs. TM_MANAGED_VPN=1 in the settings file turns it on (for testing).
    managed_vpn: bool = field(default_factory=lambda: env("TM_MANAGED_VPN", "0").lower() in ("1", "true", "yes"))   # routers ping this each minute (WAN latency/loss)
    # nightly configuration backups
    backup_hour: int = field(default_factory=lambda: int(env("TM_BACKUP_HOUR", "2")))          # server local time
    backup_keep_versions: int = field(default_factory=lambda: int(env("TM_BACKUP_KEEP", "10")))   # versions per router

    @property
    def entra_configured(self):
        return all([self.entra_tenant_id, self.entra_client_id, self.entra_client_secret])

    @property
    def oidc_configured(self):
        return all([self.oidc_issuer, self.oidc_client_id, self.oidc_client_secret])

    @property
    def secure_cookies(self):
        return self.public_url.startswith("https://")


settings = Settings()


def master_key() -> bytes:
    """32 random bytes, created on first run (production: created by the installer, root-owned, readable by the service)."""
    p = settings.key_file
    if not p.is_file():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(secrets.token_bytes(32))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    key = p.read_bytes()
    if len(key) < 32:
        raise RuntimeError(f"{p} is too short - it must hold at least 32 random bytes.")
    return key
