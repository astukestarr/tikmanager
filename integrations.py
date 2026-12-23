"""ConnectWise PSA and IT Glue.

- Credentials are entered on Admin > Integrations and stored in the settings table encrypted with the vault (AES-256-GCM,
  bound to 'integration:<kind>'); secrets are never sent back to the browser - the page only learns whether one is saved.
- ConnectWise PSA: list companies, import/link clients, reconcile billing, and open/close tickets. A read-only API member
  covers the reports; the write features need more (see the security-role options in README.md "Integrations").
- IT Glue: link clients to IT Glue organizations and keep each router documented as a configuration (name, model, serial,
  WAN IP, RouterOS version, link back to TikManager) - nightly when enabled, or on demand.
In dev mode, the value "demo" (CW site / IT Glue API key) returns sample data instead of calling the real services.
"""
import base64
import ipaddress
import json
import re
import socket
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

ITG_REGIONS = {"us": "https://api.itglue.com", "eu": "https://api.eu.itglue.com", "au": "https://api.au.itglue.com"}
FIELDS = {   # name -> secret?
    "cw": {"site": False, "company": False, "public_key": False, "private_key": True, "client_id": False, "codebase": False,
           "show_types": False, "active_only": False,   # which company types / statuses the import list shows
           "mikrotik_type_id": False, "mikrotik_type_name": False},   # the Configuration Type a managed MikroTik is (billing.py)
    "itg": {"region": False, "api_key": True, "config_type_id": False, "config_status_id": False, "sync": False},
    "teams": {"webhook": True},   # a Teams Workflows "post to a channel when a webhook request is received" URL (alerts.py)
    "github": {"library": False, "token": True},
    "ipinfo": {"token": True},
    "cloudflare": {"token": True},   # Cloudflare Radar - verified internet outages per ISP (isp.py)   # IPinfo Lite - country data for region blocking (geoip.py)   # community script library (scriptlib.py); the token is only for sharing
    "mail": {"provider": False, "from_address": False, "from_name": False, "tenant_id": False, "client_id": False, "client_secret": True,
             "host": False, "port": False, "security": False, "username": False, "password": True},   # mailer.py
    "offsite": {"kind": False, "host": False, "port": False, "username": False, "password": True, "folder": False, "url": False,
                "verify": False, "what": False, "passphrase": True, "schedule": False, "keep": False, "hour": False,   # offsite.py
                "path": False,   # local folder / mount
                "s3_endpoint": False, "s3_region": False, "s3_bucket": False, "s3_access_key": False, "s3_secret_key": True, "s3_prefix": False,
                "az_account": False, "az_container": False, "az_prefix": False, "az_endpoint": False, "az_sas": True, "az_key": True,
                "g_sa_json": True, "g_folder_id": False},   # same destinations as log archiving (archivedest.py)
    "archive": {"dest": False, "enabled": False, "what": False, "keep_months": False, "passphrase": True,   # logarchive.py / archivedest.py
                "path": False,   # local folder / mount
                "host": False, "port": False, "username": False, "password": True, "url": False, "folder": False, "verify": False,   # ftp/ftps/webdav
                "s3_endpoint": False, "s3_region": False, "s3_bucket": False, "s3_access_key": False, "s3_secret_key": True, "s3_prefix": False,
                "az_account": False, "az_container": False, "az_prefix": False, "az_endpoint": False, "az_sas": True, "az_key": True,
                "g_sa_json": True, "g_folder_id": False},   # Google Drive service-account key + folder id
}
DEFAULTS = {"cw": {"site": "api-na.myconnectwise.net", "codebase": "v4_6_release", "active_only": "1"}, "itg": {"region": "us", "sync": "1"},
            "github": {"library": "astukestarr/routeros-scripts"}}


class IntegrationError(Exception):
    pass


def norm(name):
    """Company names for matching: lower case, no punctuation or common suffixes."""
    n = re.sub(r"[^a-z0-9 ]", " ", (name or "").lower())
    return " ".join(w for w in n.split() if w not in ("inc", "llc", "ltd", "co", "corp", "corporation", "company", "the", "pc", "pllc"))


# Where each integration sends its saved secrets: change any "to" field and the "secrets" must be typed again
# (Integrations._same_destination). Integrations that only talk to one fixed service (Teams, GitHub, IPinfo,
# Cloudflare) aren't listed. Encryption passphrases never leave the server, so they aren't either.
_STORE = ("host", "port", "url", "s3_endpoint", "s3_region", "s3_bucket", "az_account", "az_endpoint")
_STORE_SECRETS = ("password", "s3_secret_key", "az_sas", "az_key", "g_sa_json")
DESTINATION = {
    "cw": {"to": ("site",), "secrets": ("private_key",)},
    "itg": {"to": ("region",), "secrets": ("api_key",)},
    "mail": {"to": ("provider", "host", "port", "tenant_id", "client_id"), "secrets": ("client_secret", "password")},
    "offsite": {"to": ("kind",) + _STORE, "secrets": _STORE_SECRETS},
    "archive": {"to": ("dest",) + _STORE, "secrets": _STORE_SECRETS},
}
SECRET_NAMES = {"private_key": "private key", "api_key": "API key", "client_secret": "client secret", "password": "password",
                "s3_secret_key": "S3 secret key", "az_sas": "SAS token", "az_key": "storage key",
                "g_sa_json": "service account key"}
PLACE_NAMES = {"site": "site", "region": "region", "provider": "how it sends", "host": "server", "port": "port",
               "tenant_id": "tenant", "client_id": "app (client) id", "url": "address", "s3_endpoint": "S3 endpoint",
               "s3_region": "S3 region", "s3_bucket": "bucket", "az_account": "storage account", "az_endpoint": "Azure endpoint"}


def _public_host(host):
    """Refuse a host name that resolves to a private, loopback or link-local address (or doesn't resolve)."""
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}
    except OSError:
        raise ValueError(f"{host} can't be found - check the spelling.") from None
    if not addrs or not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs):
        raise ValueError(f"{host} is on a private network address - the site has to be ConnectWise on the internet.")


class Integrations:
    def __init__(self, db, vault, s):
        self.db, self.vault, self.s = db, vault, s
        self._cache = {}
        self.sync_state = {"running": False}

    # --- settings ---------------------------------------------------------------------------------------------
    def _raw(self, kind):
        v = self.db.setting(f"integration_{kind}")
        if not v:
            return {}
        try:
            blob = json.loads(v)
            return json.loads(self.vault.open(base64.b64decode(blob["data"]), blob["enc"], f"integration:{kind}"))
        except Exception:  # noqa: BLE001 - unreadable (e.g. master key replaced): treat as not configured
            traceback.print_exc()
            return {}

    def config(self, kind):
        return {**DEFAULTS.get(kind, {}), **self._raw(kind)}

    def public(self, kind):
        c = self.config(kind)
        out = {k: ("" if secret else c.get(k, "")) for k, secret in FIELDS[kind].items()}
        out.update({f"{k}_set": bool(c.get(k)) for k, secret in FIELDS[kind].items() if secret})
        out["configured"] = self.configured(kind)
        return out

    def configured(self, kind):
        c = self.config(kind)
        if kind == "mail":
            if c.get("provider", "graph") == "graph":
                return all(c.get(k) for k in ("tenant_id", "client_id", "client_secret", "from_address"))
            return bool(c.get("host") and (c.get("from_address") or c.get("username")))
        if kind == "offsite":
            need = {"local": "path", "webdav": "url", "s3": "s3_bucket", "azure": "az_account", "gdrive": "g_folder_id"}.get(c.get("kind"), "host")
            return bool(c.get(need))
        need = {"cw": ("site", "company", "public_key", "private_key", "client_id"), "teams": ("webhook",), "github": ("token",), "ipinfo": ("token",), "cloudflare": ("token",)}.get(kind, ("api_key",))
        return all(c.get(k) for k in need)

    def save(self, kind, data):
        c = self._raw(kind)
        before = self.config(kind)   # what it connects to now (with defaults), to spot a changed destination
        entered = set()
        for k, secret in FIELDS[kind].items():
            if k not in data:
                continue
            v = str(data.get(k) or "").strip()[:8000 if k == "g_sa_json" else 4000 if k in ("show_types", "webhook") else 300]
            if secret and not v:
                continue   # blank = keep the saved secret
            if secret:
                entered.add(k)
            c[k] = v
        for k in data.get("clear") or []:
            if k in FIELDS[kind]:
                c.pop(k, None)
        if kind == "cw" and c.get("site"):
            c["site"] = re.sub(r"^https?://", "", c["site"]).strip("/")
            if not re.fullmatch(r"[A-Za-z0-9.-]+", c["site"]):
                raise ValueError("The site is a host name like api-na.myconnectwise.net.")
            if c["site"] != "demo" and c["site"] != before.get("site"):
                _public_host(c["site"])   # ConnectWise is on the internet: never this server or the network it sits on
        self._same_destination(kind, before, c, entered)
        if kind == "teams" and c.get("webhook") and c["webhook"] != "demo":
            u = urllib.parse.urlparse(c["webhook"])
            if u.scheme != "https" or not (u.hostname or "").endswith((".logic.azure.com", ".powerplatform.com", ".webhook.office.com")):
                raise ValueError("Paste the HTTPS URL from the Teams workflow \"Post to a channel when a webhook request is received\".")
        if kind == "github" and c.get("library") and not re.fullmatch(r"[\w.-]+/[\w.-]+", c["library"]):
            raise ValueError("The library is a GitHub repository like owner/repository.")
        if kind == "itg" and c.get("region", "us") not in ITG_REGIONS:
            raise ValueError("Pick the IT Glue region.")
        blob, enc = self.vault.seal(json.dumps(c).encode(), f"integration:{kind}")
        self.db.set_setting(f"integration_{kind}", json.dumps({"data": base64.b64encode(blob).decode(), "enc": enc}))
        self._cache.clear()

    @staticmethod
    def _same_destination(kind, before, after, entered):
        """A saved password or key is only ever sent where it was saved for. Changing where it goes (host, URL, account
        ...) without typing it again would let anyone who may edit the settings - but can never read the secret - send
        it to a server of their own, so that's refused."""
        dest = DESTINATION.get(kind)
        if not dest:
            return
        moved = [k for k in dest["to"] if str(before.get(k) or "").strip().lower() != str(after.get(k) or "").strip().lower()]
        if not moved:
            return
        kept = [k for k in dest["secrets"] if before.get(k) and after.get(k) and k not in entered]
        if kept and moved[0] in ("kind", "dest"):   # another kind of storage: the old service's secrets are no use to it
            for k in kept:
                after.pop(k, None)
        elif kept:
            names = " and ".join(SECRET_NAMES.get(k, k) for k in kept)
            where = ", ".join(PLACE_NAMES.get(k, k) for k in moved)
            raise ValueError(f"You changed where this connects ({where}) - type the {names} again. A saved "
                             "secret is never sent to a new address.")

    # --- HTTP -------------------------------------------------------------------------------------------------
    @staticmethod
    def _http(method, url, headers, body=None, timeout=30):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={"Accept": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            detail = e.read()[:400].decode("utf-8", "replace")
            try:
                j = json.loads(detail)
                detail = j.get("message") or (j.get("errors") or [{}])[0].get("detail") or (j.get("errors") or [{}])[0].get("title") or detail
            except (ValueError, AttributeError, IndexError):
                pass
            hint = {401: " (check the keys)", 403: " (the API member/key lacks permission)", 404: " (check the site / region)"}.get(e.code, "")
            raise IntegrationError(f"HTTP {e.code}{hint}: {str(detail)[:200]}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise IntegrationError(f"Couldn't reach the service: {getattr(e, 'reason', e)}") from None

    def _cached(self, key, fn, ttl=300):
        hit = self._cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        v = fn()
        self._cache[key] = (time.time(), v)
        return v

    def _demo(self, kind):
        c = self.config(kind)
        return self.s.dev and (c.get("site") if kind == "cw" else c.get("api_key")) == "demo"

    # --- ConnectWise PSA --------------------------------------------------------------------------------------
    def _cw(self, path, params=None, method="GET", body=None):
        c = self.config("cw")
        if not self.configured("cw"):
            raise IntegrationError("ConnectWise PSA isn't set up yet.")
        token = base64.b64encode(f"{c['company']}+{c['public_key']}:{c['private_key']}".encode()).decode()
        url = f"https://{c['site']}/{(c.get('codebase') or 'v4_6_release').strip('/')}/apis/3.0{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return self._http(method, url, {"Authorization": f"Basic {token}", "clientId": c["client_id"], "Content-Type": "application/json"}, body)

    # tickets (alerts.py, upgrades.py): the API member needs Service Desk > Service Tickets add/edit/inquire, Close Service
    # Tickets edit/inquire to close them, and Companies > Manage Attachments add to attach a backup (see README "Integrations")
    def cw_boards(self):
        if self._demo("cw"):
            return [{"id": 1, "name": "Help Desk"}, {"id": 2, "name": "Network Alerts"}]
        return [{"id": b["id"], "name": b.get("name", "")} for b in self._cw("/service/boards", {"conditions": "inactiveFlag=false", "fields": "id,name", "pageSize": 200}) or []]

    def cw_statuses(self, board_id):
        if self._demo("cw"):
            return [{"id": 11, "name": "New", "closed": False}, {"id": 12, "name": "In Progress", "closed": False}, {"id": 19, "name": ">Closed", "closed": True}]
        return [{"id": s["id"], "name": s.get("name", ""), "closed": bool(s.get("closedStatus"))}
                for s in self._cw(f"/service/boards/{int(board_id)}/statuses", {"fields": "id,name,closedStatus", "pageSize": 200}) or []]

    def cw_priorities(self):
        if self._demo("cw"):
            return [{"id": 4, "name": "Priority 1 - Emergency"}, {"id": 8, "name": "Priority 3 - Normal"}]
        return [{"id": p["id"], "name": p.get("name", "")} for p in self._cw("/service/priorities", {"fields": "id,name", "pageSize": 100}) or []]

    def cw_ticket(self, company_id, board_id, summary, text, status_id=None, priority_id=None):
        """Open a service ticket; returns its number."""
        if self._demo("cw"):
            return 90000 + int(time.time()) % 10000
        body = {"summary": summary[:100], "board": {"id": int(board_id)}, "company": {"id": int(company_id)}, "initialDescription": text[:8000]}
        if status_id:
            body["status"] = {"id": int(status_id)}
        if priority_id:
            body["priority"] = {"id": int(priority_id)}
        return (self._cw("/service/tickets", method="POST", body=body) or {}).get("id")

    def cw_close(self, ticket_id, text, closed_status_id=None):
        """Add an internal note, and close the ticket if a closed status is set."""
        if self._demo("cw"):
            return
        self._cw(f"/service/tickets/{int(ticket_id)}/notes", method="POST", body={"text": text[:8000], "internalAnalysisFlag": True})
        if closed_status_id:
            self._cw(f"/service/tickets/{int(ticket_id)}", method="PATCH",
                     body=[{"op": "replace", "path": "status", "value": {"id": int(closed_status_id)}}])

    def cw_attach(self, ticket_id, filename, data, title=None):
        """Attach a document (e.g. a pre-upgrade backup) to a ConnectWise ticket via /system/documents (multipart).
        Best-effort: the exact shape varies by ConnectWise version, so callers must tolerate an IntegrationError."""
        if self._demo("cw"):
            return {"id": 1}
        if isinstance(data, str):
            data = data.encode()
        c = self.config("cw")
        token = base64.b64encode(f"{c['company']}+{c['public_key']}:{c['private_key']}".encode()).decode()
        url = f"https://{c['site']}/{(c.get('codebase') or 'v4_6_release').strip('/')}/apis/3.0/system/documents"
        boundary = "----tikmanager" + str(int(time.time() * 1000))
        parts = []
        for k, v in (("recordType", "Ticket"), ("recordId", str(int(ticket_id))), ("title", (title or filename)[:100])):
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                     f'Content-Type: application/octet-stream\r\n\r\n'.encode() + data + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        req = urllib.request.Request(url, data=b"".join(parts), method="POST", headers={
            "Authorization": f"Basic {token}", "clientId": c["client_id"], "Accept": "application/json",
            "Content-Type": f"multipart/form-data; boundary={boundary}"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raise IntegrationError(f"HTTP {e.code}: {e.read()[:200].decode('utf-8', 'replace')}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise IntegrationError(f"Couldn't reach ConnectWise: {getattr(e, 'reason', e)}") from None

    def teams_post(self, card):
        """Post an Adaptive Card to the Teams workflow webhook."""
        url = self.config("teams").get("webhook")
        if not url:
            raise IntegrationError("No Teams webhook saved.")
        if url == "demo" and self.s.dev:
            return
        self._http("POST", url, {"Content-Type": "application/json"},
                   {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]})

    def cw_test(self):
        if self._demo("cw"):
            return "Connected to ConnectWise PSA (demo data)."
        info = self._cw("/system/info") or {}
        return f"Connected to ConnectWise PSA {info.get('version', '')}".strip() + "."

    def cw_companies(self, refresh=False):
        if refresh:
            self._cache.pop("cw_companies", None)
        if self._demo("cw"):
            return [{"id": 100 + i, "identifier": n.replace(" ", "")[:12], "name": n, "status": "Active", "types": t}
                    for i, (n, t) in enumerate([("Example MSP (internal)", "Internal"), ("Bluebird Farms", "Client"), ("Acme Dental", "Client"),
                                                ("Hillside Clinic", "Client"), ("Old Customer LLC", "Former Client"),
                                                ("Depot Theater Company", ""), ("Ingram Micro", "Vendor")])]

        def load():
            out, page = [], 1
            while page < 50:
                batch = self._cw("/company/companies", {"conditions": "deletedFlag=false", "fields": "id,identifier,name,status/name,types",
                                                        "orderBy": "name", "pageSize": 1000, "page": page}) or []
                out += [{"id": x["id"], "identifier": x.get("identifier", ""), "name": x.get("name", ""),
                         "status": (x.get("status") or {}).get("name", ""), "types": ", ".join(t.get("name", "") for t in x.get("types") or [])}
                        for x in batch]
                if len(batch) < 1000:
                    return out
                page += 1
            return out
        return self._cached("cw_companies", load)

    def cw_find(self, q):
        """Look a company up in ConnectWise by name, deleted ones included - explains why it isn't in the list."""
        q = re.sub(r"[^\w &.,'-]", "", q)[:60].replace("'", "\\'").strip()
        if not q:
            return []
        if self._demo("cw"):
            return [c | {"deleted": False} for c in self.cw_companies() if q.lower() in c["name"].lower()]
        rows = self._cw("/company/companies", {"conditions": f"name like '%{q}%'", "fields": "id,identifier,name,status/name,types,deletedFlag",
                                               "pageSize": 50}) or []
        return [{"id": x["id"], "identifier": x.get("identifier", ""), "name": x.get("name", ""), "status": (x.get("status") or {}).get("name", ""),
                 "types": ", ".join(t.get("name", "") for t in x.get("types") or []), "deleted": bool(x.get("deletedFlag"))} for x in rows]

    # --- ConnectWise configurations & agreement billing (the "managed but not billed" report) ----------------
    def cw_config_types(self):
        """Configuration types in ConnectWise, so an admin can say which one a managed MikroTik is."""
        if self._demo("cw"):
            return [{"id": 25, "name": "Managed Router"}, {"id": 12, "name": "Firewall"}, {"id": 8, "name": "Network Switch"},
                    {"id": 31, "name": "Wireless AP"}, {"id": 5, "name": "Server"}]
        return [{"id": t["id"], "name": t.get("name", "")} for t in
                self._cw("/company/configurations/types", {"conditions": "inactiveFlag=false", "fields": "id,name", "orderBy": "name", "pageSize": 1000}) or []]

    def cw_configurations(self, company_id, type_id=None):
        """Every configuration for a ConnectWise company (optionally just one type), with the fields the matcher needs."""
        if self._demo("cw"):
            return self._demo_configs(int(company_id))
        cond = f"company/id={int(company_id)}"
        if type_id:
            cond += f" and type/id={int(type_id)}"
        out, page = [], 1
        while page < 50:
            batch = self._cw("/company/configurations", {"conditions": cond, "orderBy": "name", "pageSize": 1000, "page": page,
                             "fields": "id,name,serialNumber,modelNumber,tagNumber,site/name,status/name,type/name,activeFlag"}) or []
            for c in batch:
                status = (c.get("status") or {}).get("name", "")
                if c.get("activeFlag") is False or status.lower() in ("inactive", "archived", "disposed", "retired", "decommissioned"):
                    continue   # skip inactive/retired configurations - only active ones should show up for billing
                out.append({"id": c["id"], "name": c.get("name", ""), "serial": c.get("serialNumber") or "", "model": c.get("modelNumber") or "",
                            "site": (c.get("site") or {}).get("name", ""), "status": status, "type": (c.get("type") or {}).get("name", "")})
            if len(batch) < 1000:
                break
            page += 1
        return out

    def cw_billed(self, company_id):
        """Billing markers for a company's active agreements, each as {agreement, name, config_ids}. The primary link is a
        configuration attached to the agreement itself (the agreement's Configurations tab, /finance/agreements/{id}/
        configurations); additions are also read as a fallback (a config set on an addition, or an addition named after
        the config / carrying its serial). billing_report then decides which managed MikroTik each marker bills."""
        if self._demo("cw"):
            return self._demo_billed(int(company_id))
        out = []
        ags = self._cw("/finance/agreements", {"conditions": f"company/id={int(company_id)} and cancelledFlag=false",
                       "fields": "id,name", "pageSize": 1000}) or []
        for ag in ags:
            name = ag.get("name", "")
            try:   # configurations attached to the agreement - the main way a managed unit is put on an agreement here
                # GET .../configurations returns a list of ConfigurationReference ({id, deviceIdentifier}) - each item's
                # own id IS the configuration id (it is NOT wrapped in a "configuration" field).
                acfgs = self._cw(f"/finance/agreements/{int(ag['id'])}/configurations", {"fields": "id,deviceIdentifier", "pageSize": 1000}) or []
            except IntegrationError as e:
                if "404" in str(e):
                    acfgs = []   # older ConnectWise without that sub-list: fall back to additions only
                else:
                    raise   # e.g. a 403 - surface it so the user knows the API member needs access to agreement configurations
            cids = [ac["id"] for ac in acfgs if isinstance(ac, dict) and ac.get("id")]
            if cids:
                out.append({"agreement": name, "name": "", "config_ids": cids})
            adds = self._cw(f"/finance/agreements/{int(ag['id'])}/additions",
                            {"fields": "id,invoiceDescription,description,quantity,cancelledDate,configuration,configurationId", "pageSize": 1000}) or []
            for a in adds:
                if a.get("cancelledDate"):
                    continue
                out.append({"agreement": name, "name": a.get("invoiceDescription") or a.get("description") or "",
                            "config_ids": self._addition_config_ids(a)})
        return out

    @staticmethod
    def _addition_config_ids(a):
        """Config ids referenced by an agreement addition - tolerant of where ConnectWise exposes them."""
        ids = []
        c = a.get("configuration")
        if isinstance(c, dict) and c.get("id"):
            ids.append(c["id"])
        if a.get("configurationId"):
            ids.append(a["configurationId"])
        for c2 in a.get("configurations") or []:
            if isinstance(c2, dict) and c2.get("id"):
                ids.append(c2["id"])
            elif isinstance(c2, int):
                ids.append(c2)
        return ids

    def cw_create_configuration(self, company_id, type_id, name, serial, model, site):
        """Create a configuration in ConnectWise for a managed MikroTik (used from the billing reconciliation)."""
        if self._demo("cw"):
            return {"id": 7000 + int(time.time()) % 1000, "name": name, "serial": serial, "model": model, "site": site,
                    "status": "Active", "type": "Managed Router"}
        body = {"name": name[:100], "type": {"id": int(type_id)}, "company": {"id": int(company_id)}}
        if serial:
            body["serialNumber"] = str(serial)[:50]
        if model:
            body["modelNumber"] = str(model)[:50]
        if site:
            body["site"] = {"name": str(site)[:100]}
        c = self._cw("/company/configurations", method="POST", body=body) or {}
        return {"id": c.get("id"), "name": c.get("name", ""), "serial": c.get("serialNumber") or "", "model": c.get("modelNumber") or "",
                "site": (c.get("site") or {}).get("name", ""), "status": (c.get("status") or {}).get("name", ""), "type": (c.get("type") or {}).get("name", "")}

    def _demo_configs(self, company_id):
        org = self.db.one("SELECT id FROM orgs WHERE cw_id=?", (company_id,))
        if not org:
            return []
        devs = self.db.q("SELECT name, serial, model, site FROM devices WHERE org_id=? AND state='adopted' ORDER BY name", (org["id"],))
        out = []
        for i, d in enumerate(devs):
            if i == 0 and len(devs) > 1:   # leave one router without a config so "Create in ConnectWise" has something to do
                continue
            out.append({"id": 5000 + company_id * 100 + i, "name": d["name"], "serial": d["serial"] or f"DEMO-{company_id}-{i}",
                        "model": d["model"] or "RB5009", "site": d["site"] or "", "status": "Active", "type": "Managed Router"})
        out.append({"id": 5900 + company_id * 100, "name": "Old-Decommissioned-RB", "serial": f"STALE-{company_id}", "model": "RB3011",
                    "site": "", "status": "Active", "type": "Managed Router"})   # a stale CW config with no managed router
        return out

    def _demo_billed(self, company_id):
        out = []
        for i, c in enumerate(self._demo_configs(company_id)):
            if i % 2 == 0:   # bill every other one, so some routers show as missed billing
                out.append({"agreement": "Managed Services - Monthly", "name": c["name"], "config_ids": [c["id"]]})
        return out

    # --- IT Glue ----------------------------------------------------------------------------------------------
    def _itg(self, method, path, params=None, body=None):
        c = self.config("itg")
        if not self.configured("itg"):
            raise IntegrationError("IT Glue isn't set up yet.")
        url = ITG_REGIONS.get(c.get("region") or "us", ITG_REGIONS["us"]) + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return self._http(method, url, {"x-api-key": c["api_key"], "Content-Type": "application/vnd.api+json"}, body)

    def _itg_all(self, path, params=None):
        out, page = [], 1
        while page < 50:
            r = self._itg("GET", path, {**(params or {}), "page[size]": 1000, "page[number]": page}) or {}
            out += r.get("data") or []
            if not (r.get("meta") or {}).get("next-page"):
                return out
            page += 1
        return out

    def itg_test(self):
        if self._demo("itg"):
            return "Connected to IT Glue (demo data)."
        r = self._itg("GET", "/organizations", {"page[size]": 1}) or {}
        return f"Connected to IT Glue - {(r.get('meta') or {}).get('total-count', '?')} organizations."

    def itg_lookups(self, refresh=False):
        """Organizations, configuration types and statuses (for the mapping table and the sync settings)."""
        if refresh:
            self._cache.pop("itg_lookups", None)
        if self._demo("itg"):
            return {"orgs": [{"id": str(9000 + i), "name": n} for i, n in enumerate(["Example MSP (internal)", "Bluebird Farms Inc.", "Acme Dental", "Hillside Clinic"])],
                    "types": [{"id": "1", "name": "Firewall"}, {"id": "2", "name": "Router"}, {"id": "3", "name": "Switch"}],
                    "statuses": [{"id": "10", "name": "Active"}, {"id": "11", "name": "Inactive"}]}

        def load():
            pick = lambda rows: sorted(({"id": x["id"], "name": (x.get("attributes") or {}).get("name", "")} for x in rows), key=lambda x: x["name"].lower())
            return {"orgs": pick(self._itg_all("/organizations", {"sort": "name"})), "types": pick(self._itg_all("/configuration_types")),
                    "statuses": pick(self._itg_all("/configuration_statuses"))}
        return self._cached("itg_lookups", load)

    def itg_sync_device(self, d, org_itg_id, public_url):
        c = self.config("itg")
        mac = next((i.get("mac") for i in json.loads(d.get("interfaces") or "[]") if i.get("name") == "ether1" and i.get("mac")), "")
        attrs = {"name": d["name"], "hostname": d.get("identity") or d["name"], "primary-ip": d.get("wan_ip") or None,
                 "serial-number": d.get("serial") or None, "mac-address": mac or None,
                 "operating-system-notes": f"RouterOS {(d.get('version') or '').split(' ')[0]}".strip(),
                 "notes": f"MikroTik {d.get('model') or ''}. Managed in TikManager: {public_url}/#router/{d['id']}"}
        if c.get("config_type_id"):
            attrs["configuration-type-id"] = int(c["config_type_id"])
        if c.get("config_status_id"):
            attrs["configuration-status-id"] = int(c["config_status_id"])
        attrs = {k: v for k, v in attrs.items() if v is not None}
        if self._demo("itg"):
            return d.get("itg_config_id") or str(70000 + d["id"])
        cid = d.get("itg_config_id")
        if not cid and d.get("serial"):   # an existing configuration with the same serial (e.g. documented by hand)
            found = self._itg("GET", "/configurations", {"filter[organization_id]": org_itg_id, "filter[serial_number]": d["serial"]}) or {}
            cid = ((found.get("data") or [{}])[0]).get("id")
        if cid:
            try:
                self._itg("PATCH", f"/configurations/{cid}", body={"data": {"type": "configurations", "attributes": attrs}})
                return cid
            except IntegrationError as e:
                if "HTTP 404" not in str(e):
                    raise
        if not c.get("config_type_id"):
            raise IntegrationError("Pick the IT Glue configuration type for routers (Admin > Integrations) first.")
        r = self._itg("POST", "/configurations", body={"data": {"type": "configurations",
                                                                "attributes": {"organization-id": int(org_itg_id), **attrs}}})
        return (r.get("data") or {}).get("id")

    def itg_sync(self, public_url, device_ids=None):
        """Create/update an IT Glue configuration for every router whose client is linked. Returns a summary."""
        if self.sync_state["running"]:
            return self.sync_state
        self.sync_state = {"running": True, "started": time.time(), "ok": 0, "failed": 0, "skipped": 0, "errors": []}
        try:
            rows = self.db.q("""SELECT d.*, o.itg_id FROM devices d JOIN orgs o ON o.id = d.org_id WHERE d.state='adopted'""")
            for d in rows:
                if device_ids and d["id"] not in device_ids:
                    continue
                if not d["itg_id"]:
                    self.sync_state["skipped"] += 1
                    continue
                try:
                    cid = self.itg_sync_device(d, d["itg_id"], public_url)
                    self.db.run("UPDATE devices SET itg_config_id=?, itg_synced_at=?, itg_error=NULL WHERE id=?", (cid, time.time(), d["id"]))
                    self.sync_state["ok"] += 1
                except IntegrationError as e:
                    self.db.run("UPDATE devices SET itg_error=? WHERE id=?", (str(e)[:300], d["id"]))
                    self.sync_state["failed"] += 1
                    self.sync_state["errors"].append(f"{d['name']}: {e}")
        finally:
            self.sync_state.update(running=False, finished=time.time(), errors=self.sync_state["errors"][:20])
            self.db.set_setting("itg_last_sync", json.dumps(self.sync_state))
        return self.sync_state

    def loop(self, public_url):
        while True:
            time.sleep(600)
            try:
                c = self.config("itg")
                last = json.loads(self.db.setting("itg_last_sync") or "{}").get("finished", 0)
                if self.configured("itg") and c.get("sync") == "1" and time.time() - last > 86400:
                    self.itg_sync(public_url)
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def start(self, public_url):
        threading.Thread(target=self.loop, args=(public_url,), daemon=True, name="integrations").start()
