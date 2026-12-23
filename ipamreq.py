"""IP address requests: someone who can't edit IPAM (a client user, or a technician without the IPAM permission) asks
for an address in a subnet; a technician with the IPAM permission approves it (the address is then reserved in IPAM,
with the requester as its owner) or turns it down with a reason. Nothing is changed on a router - the request only
reserves the address in IPAM, so two people never hand out the same IP.

Email: the requester hears the decision, and the addresses in the IPAM setting "Email new requests to" hear about each
new request (both only when email is set up on Admin > Integrations).
"""
import ipaddress
import re
import time

from ipam import IpamError, net

STATUSES = ("pending", "approved", "rejected", "cancelled")
MAX_PENDING = 20          # open requests one person may have at a time
NOTIFY_SETTING = "ipam_request_notify"
EMAIL = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[a-z]{2,}$", re.I)
MAC = re.compile(r"^[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}$", re.I)


class IpRequests:
    def __init__(self, db, ipam, mailer=None, public_url=""):
        self.db, self.ipam, self.mailer, self.public_url = db, ipam, mailer, public_url

    # --- helpers ------------------------------------------------------------------------------------------------
    def _subnet(self, sid):
        s = self.db.one("SELECT * FROM ipam_subnets WHERE id=?", (int(sid or 0),))
        if not s:
            raise IpamError("Pick a subnet.")
        return s

    def _free(self, s, ip, skip_request=None):
        """Refuse an address that isn't usable in subnet s, already has an IPAM record, or is promised to another
        open request."""
        try:
            a = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            raise IpamError(f"{ip} isn't an IP address.") from None
        n = net(s["cidr"])
        if a not in n:
            raise IpamError(f"{a} isn't inside {s['cidr']}.")
        if n.version == 4 and n.prefixlen <= 30 and a in (n.network_address, n.broadcast_address):
            raise IpamError(f"{a} is the subnet's network or broadcast address.")
        if str(a) == (s.get("gateway") or ""):
            raise IpamError(f"{a} is the subnet's gateway.")
        if self.db.one("SELECT 1 FROM ipam_addresses WHERE subnet_id=? AND ip=?", (s["id"], str(a))):
            raise IpamError(f"{a} is already in use or reserved in IPAM.")
        if self.db.one("SELECT 1 FROM ipam_requests WHERE subnet_id=? AND ip=? AND status='pending' AND id<>?",
                       (s["id"], str(a), int(skip_request or 0))):
            raise IpamError(f"{a} is already asked for in another open request.")
        return str(a)

    def _next_free(self, s, skip_request=None):
        promised = {r["ip"] for r in self.db.q("SELECT ip FROM ipam_requests WHERE subnet_id=? AND status='pending' AND ip IS NOT NULL "
                                                "AND id<>?", (s["id"], int(skip_request or 0)))}
        taken = {r["ip"] for r in self.db.q("SELECT ip FROM ipam_addresses WHERE subnet_id=?", (s["id"],))} | promised
        n = net(s["cidr"])
        for h in (n.hosts() if n.prefixlen <= (30 if n.version == 4 else 126) else n):
            ip = str(h)
            if ip != s.get("gateway") and ip not in taken:
                return ip
            if n.num_addresses > 65536 and len(taken) > 65536:   # don't walk a huge (IPv6) range forever
                break
        raise IpamError(f"{s['cidr']} has no free address left.")

    def _row(self, r):
        return {k: r[k] for k in ("id", "org_id", "subnet_id", "ip", "hostname", "mac", "purpose", "status", "requested_by",
                                  "requested_at", "decided_by", "decided_at", "note", "address_id")} | {
            "cidr": r.get("cidr"), "subnet_name": r.get("subnet_name"), "org": r.get("org")}

    # --- reading --------------------------------------------------------------------------------------------------
    def list(self, org=None, status=None, mine=None, limit=300):
        """Requests, newest first; org limits to one organization, mine to one requester (their email)."""
        where, args = [], []
        if org is not None:
            where.append("r.org_id=?"); args.append(int(org))
        if status in STATUSES:
            where.append("r.status=?"); args.append(status)
        if mine:
            where.append("lower(r.requested_by)=lower(?)"); args.append(mine)
        sql = ("SELECT r.*, s.cidr, s.name AS subnet_name, o.name AS org FROM ipam_requests r "
               "LEFT JOIN ipam_subnets s ON s.id=r.subnet_id LEFT JOIN orgs o ON o.id=r.org_id "
               + ("WHERE " + " AND ".join(where) if where else "") +
               " ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END, r.requested_at DESC LIMIT ?")
        return [self._row(r) for r in self.db.q(sql, (*args, int(limit)))]

    def get(self, rid):
        r = self.db.one("SELECT r.*, s.cidr, s.name AS subnet_name, o.name AS org FROM ipam_requests r LEFT JOIN ipam_subnets s "
                        "ON s.id=r.subnet_id LEFT JOIN orgs o ON o.id=r.org_id WHERE r.id=?", (int(rid),))
        if not r:
            raise IpamError("That request doesn't exist.")
        return self._row(r)

    def pending_count(self, org=None):
        if org is not None:
            return self.db.one("SELECT COUNT(*) AS n FROM ipam_requests WHERE status='pending' AND org_id=?", (int(org),))["n"]
        return self.db.one("SELECT COUNT(*) AS n FROM ipam_requests WHERE status='pending'")["n"]

    # --- asking ---------------------------------------------------------------------------------------------------
    def create(self, b, who, org=None):
        """A new request. org (for client users) = the only organization the subnet may belong to."""
        s = self._subnet(b.get("subnet_id"))
        if org is not None and s.get("org_id") != org:
            raise IpamError("Pick a subnet.")
        if self.db.one("SELECT 1 FROM ipam_subnets WHERE parent_id=?", (s["id"],)):
            raise IpamError(f"{s['cidr']} is a container for other subnets - pick one of the subnets inside it.")
        purpose = str(b.get("purpose") or "").strip()[:500]
        if len(purpose) < 3:
            raise IpamError("Say what the address is for (e.g. \"Reception printer\").")
        hostname = str(b.get("hostname") or "").strip()[:120] or None
        mac = str(b.get("mac") or "").strip()[:32] or None
        if mac and not MAC.match(mac):
            raise IpamError("That MAC address doesn't look right - e.g. 00:11:22:33:44:55 (or leave it empty).")
        if self.db.one("SELECT COUNT(*) AS n FROM ipam_requests WHERE lower(requested_by)=lower(?) AND status='pending'", (who,))["n"] >= MAX_PENDING:
            raise IpamError(f"You already have {MAX_PENDING} open requests - wait for some to be answered.")
        ip = self._free(s, b["ip"]) if str(b.get("ip") or "").strip() else None
        if ip is None:
            self._next_free(s)   # tell them now if the subnet is full
        now = time.time()
        rid = self.db.run("INSERT INTO ipam_requests (org_id, subnet_id, ip, hostname, mac, purpose, status, requested_by, requested_at) "
                          "VALUES (?,?,?,?,?,?,'pending',?,?)", (s.get("org_id"), s["id"], ip, hostname, mac, purpose, who, now))
        self._tell_approvers(self.get(rid))
        return rid

    def cancel(self, rid, who, own_only=True):
        r = self.get(rid)
        if own_only and (r["requested_by"] or "").lower() != (who or "").lower():
            raise IpamError("You can only withdraw your own requests.")
        if r["status"] != "pending":
            raise IpamError(f"That request was already {r['status']}.")
        self.db.run("UPDATE ipam_requests SET status='cancelled', decided_by=?, decided_at=? WHERE id=?", (who, time.time(), r["id"]))
        return r

    # --- deciding -------------------------------------------------------------------------------------------------
    def approve(self, rid, b, who):
        """Reserve the address in IPAM and close the request. The approver may give a different address than the one
        asked for (b['ip']); with none, the address asked for, else the subnet's next free one."""
        r = self.get(rid)
        if r["status"] != "pending":
            raise IpamError(f"That request was already {r['status']}.")
        s = self._subnet(r["subnet_id"])
        given = str(b.get("ip") or "").strip() or r["ip"]
        ip = self._free(s, given, skip_request=r["id"]) if given else self._next_free(s, skip_request=r["id"])
        note = str(b.get("note") or "").strip()[:500] or None
        notes = f"Requested by {r['requested_by']}: {r['purpose']}" + (f"\nApproved by {who}: {note}" if note else f"\nApproved by {who}")
        aid = self.ipam.address_save({"subnet_id": s["id"], "ip": ip, "status": "reserved", "hostname": r["hostname"] or "",
                                      "mac": r["mac"] or "", "owner": r["requested_by"], "notes": notes}, who)
        self.db.run("UPDATE ipam_requests SET status='approved', ip=?, decided_by=?, decided_at=?, note=?, address_id=? WHERE id=?",
                    (ip, who, time.time(), note, aid, r["id"]))
        r = self.get(rid)
        self._tell_requester(r)
        return r

    def reject(self, rid, b, who):
        r = self.get(rid)
        if r["status"] != "pending":
            raise IpamError(f"That request was already {r['status']}.")
        note = str(b.get("note") or "").strip()[:500]
        if len(note) < 3:
            raise IpamError("Say why, so the person who asked knows what to do instead.")
        self.db.run("UPDATE ipam_requests SET status='rejected', decided_by=?, decided_at=?, note=? WHERE id=?", (who, time.time(), note, r["id"]))
        r = self.get(rid)
        self._tell_requester(r)
        return r

    # --- email ----------------------------------------------------------------------------------------------------
    def notify_list(self):
        return [e for e in re.split(r"[,;\s]+", self.db.setting(NOTIFY_SETTING) or "") if e]

    def set_notify_list(self, raw):
        emails = [e.strip() for e in re.split(r"[,;\s]+", str(raw or "")) if e.strip()]
        bad = [e for e in emails if not EMAIL.match(e)]
        if bad:
            raise IpamError(f"Not an email address: {bad[0]}")
        if len(emails) > 20:
            raise IpamError("Give at most 20 addresses.")
        self.db.set_setting(NOTIFY_SETTING, ", ".join(emails))
        return emails

    def _send(self, to, subject, text):
        if not (self.mailer and to and self.mailer.configured()):
            return
        try:
            self.mailer.send(to, subject, text + "\n\n- TikManager")
        except Exception:  # noqa: BLE001 - an email failure never undoes the request or the decision
            pass

    def _tell_approvers(self, r):
        where = f"{r['cidr']}" + (f" ({r['subnet_name']})" if r.get("subnet_name") else "") + (f" for {r['org']}" if r.get("org") else "")
        self._send(self.notify_list(), f"IP address request: {where}",
                   f"{r['requested_by']} asked for {'the address ' + r['ip'] if r['ip'] else 'an address'} in {where}.\n"
                   f"For: {r['purpose']}" + (f"\nDevice: {r['hostname']}" if r["hostname"] else "") + (f"\nMAC: {r['mac']}" if r["mac"] else "") +
                   f"\n\nApprove or turn it down in IPAM > Requests: {self.public_url}/ipam#requests")

    def _tell_requester(self, r):
        if not EMAIL.match(r["requested_by"] or ""):
            return
        if r["status"] == "approved":
            text = (f"Your request for an IP address in {r['cidr']} was approved by {r['decided_by']}.\n\nYour address: {r['ip']}"
                    + (f"\nNote: {r['note']}" if r["note"] else "") + f"\nFor: {r['purpose']}\n\nIt's reserved for you in IPAM. "
                    "Set it on the device (or ask your IT provider to add a DHCP reservation for it).")
        else:
            text = f"Your request for an IP address in {r['cidr']} ({r['purpose']}) was turned down by {r['decided_by']}.\n\nReason: {r['note']}"
        self._send([r["requested_by"]], f"IP address request {r['status']}: {r['cidr']}", text)
