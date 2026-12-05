#!/usr/bin/env python3
"""
nas-ip-knock: Lightweight authenticated dynamic nftables whitelist daemon for NAS.
- Zero third-party dependencies (Python 3 standard library only).
- Works alongside /root/nft.sh using dedicated sets: dyn_whitelist_v4 / dyn_whitelist_v6.
- Uses HMAC-SHA256 + timestamp + nonce replay protection + failure rate limiting.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import signal
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_CONFIG_PATH = "/etc/nas-ip-knock/config.json"
CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9._-]{8,128}$")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("nas-ip-knock")


def load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    defaults = {
        "listen_host": "0.0.0.0",
        "listen_port": 8861,
        "secret": "",
        "ttl_seconds": 86400,
        "max_skew_seconds": 120,
        "rate_limit_max_failures": 5,
        "rate_limit_ban_seconds": 600,
        "trust_proxy_ip": False,
        "nft_table": "inet filter",
        "dyn_set_v4": "dyn_whitelist_v4",
        "dyn_set_v6": "dyn_whitelist_v6",
        "static_set_v4": "whitelist_v4",
        "static_set_v6": "whitelist_v6",
        "tcp_ports_set": "whitelist_tcp_ports",
        "udp_ports_set": "whitelist_udp_ports",
        "state_file": "/var/lib/nas-ip-knock/state.json",
        "tls_cert": "",
        "tls_key": "",
    }
    defaults.update(cfg)
    if not defaults["secret"] or len(str(defaults["secret"])) < 16:
        raise ValueError("config.json must specify a 'secret' with at least 16 characters")
    return defaults


def normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(raw_ip.strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


class NftManager:
    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        parts = cfg["nft_table"].split()
        if len(parts) != 2:
            raise ValueError(f"Invalid nft_table: {cfg['nft_table']}")
        self.family, self.table = parts

    def _run(self, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        cmd = ["nft", *args]
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=check,
            timeout=10,
        )

    def _dyn_set_for(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        return self.cfg["dyn_set_v4"] if addr.version == 4 else self.cfg["dyn_set_v6"]

    def add_ip(self, ip_str: str) -> None:
        addr = normalize_ip(ip_str)
        set_name = self._dyn_set_for(addr)
        res = self._run(
            ["add", "element", self.family, self.table, set_name, "{", str(addr), "}"],
            check=False,
        )
        if res.returncode != 0:
            # nft add element is idempotent on newer kernels, ignore "File exists" if any
            if "File exists" not in res.stderr:
                raise RuntimeError(f"nft add element failed: {res.stderr.strip()}")

    def delete_ip(self, ip_str: str) -> None:
        addr = normalize_ip(ip_str)
        set_name = self._dyn_set_for(addr)
        res = self._run(
            ["delete", "element", self.family, self.table, set_name, "{", str(addr), "}"],
            check=False,
        )
        if res.returncode != 0:
            # Ignore if element was already absent
            err = res.stderr.strip()
            if "No such file or directory" not in err and "does not exist" not in err:
                raise RuntimeError(f"nft delete element failed: {err}")

    def list_set(self, set_name: str) -> list[str]:
        res = self._run(
            ["-j", "list", "set", self.family, self.table, set_name],
            check=False,
        )
        if res.returncode != 0:
            return []
        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError:
            return []
        items: list[str] = []
        for entry in data.get("nftables", []):
            s = entry.get("set")
            if not s or s.get("name") != set_name:
                continue
            for elem in s.get("elem", []):
                if isinstance(elem, (str, int)):
                    items.append(str(elem))
                elif isinstance(elem, dict):
                    if "prefix" in elem:
                        p = elem["prefix"]
                        items.append(f"{p['addr']}/{p['len']}")
                    elif "range" in elem:
                        r = elem["range"]
                        items.append(f"{r[0]}-{r[1]}")
                    elif "elem" in elem and isinstance(elem["elem"], dict):
                        val = elem["elem"].get("val")
                        if val is not None:
                            items.append(str(val))
        return items


class WhitelistState:
    def __init__(self, cfg: dict[str, Any], nft: NftManager):
        self.cfg = cfg
        self.nft = nft
        self.path = Path(cfg["state_file"])
        self.lock = threading.Lock()
        self.clients: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            self.clients = {}
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            clients = data.get("clients", {})
            if isinstance(clients, dict):
                self.clients = clients
            else:
                self.clients = {}
        except Exception as e:
            log.warning("Failed to load state file %s: %s", self.path, e)
            self.clients = {}

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        payload = {
            "version": 1,
            "updated_at": int(time.time()),
            "clients": self.clients,
        }
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def _ip_in_use_by_others_locked(self, ip_str: str, ver_key: str, exclude_client: str | None) -> bool:
        for cid, rec in self.clients.items():
            if cid == exclude_client:
                continue
            if rec.get(ver_key) == ip_str:
                return True
        return False

    def cleanup_expired(self) -> list[dict[str, Any]]:
        removed: list[dict[str, Any]] = []
        now = int(time.time())
        ttl = int(self.cfg.get("ttl_seconds", 0))
        if ttl <= 0:
            return removed

        with self.lock:
            changed = False
            for cid in list(self.clients.keys()):
                rec = self.clients[cid]
                expires_at = int(rec.get("expires_at", 0))
                if expires_at > 0 and now >= expires_at:
                    for ver_key in ("v4", "v6"):
                        old_ip = rec.get(ver_key)
                        if old_ip and not self._ip_in_use_by_others_locked(old_ip, ver_key, cid):
                            try:
                                self.nft.delete_ip(old_ip)
                            except Exception as e:
                                log.error("Failed to remove expired IP %s: %s", old_ip, e)
                    removed.append({"client_id": cid, "v4": rec.get("v4"), "v6": rec.get("v6")})
                    del self.clients[cid]
                    changed = True
            if changed:
                self._save_locked()
        if removed:
            log.info("Expired and removed dynamic entries: %s", removed)
        return removed

    def restore_to_nft(self) -> dict[str, Any]:
        self.cleanup_expired()
        restored_v4: list[str] = []
        restored_v6: list[str] = []
        with self.lock:
            for cid, rec in self.clients.items():
                if rec.get("v4"):
                    self.nft.add_ip(rec["v4"])
                    restored_v4.append(rec["v4"])
                if rec.get("v6"):
                    self.nft.add_ip(rec["v6"])
                    restored_v6.append(rec["v6"])
        return {"v4": sorted(set(restored_v4)), "v6": sorted(set(restored_v6))}

    def knock(self, client_id: str, addr: ipaddress.IPv4Address | ipaddress.IPv6Address, note: str = "") -> dict[str, Any]:
        self.cleanup_expired()
        now = int(time.time())
        ttl = int(self.cfg.get("ttl_seconds", 0))
        expires_at = now + ttl if ttl > 0 else 0
        ip_str = str(addr)
        ver_key = "v4" if addr.version == 4 else "v6"

        with self.lock:
            rec = self.clients.get(client_id, {})
            old_ip = rec.get(ver_key)

            # Always add new IP first so switching never drops active traffic
            self.nft.add_ip(ip_str)

            if old_ip == ip_str:
                status = "unchanged"
            elif old_ip:
                status = "updated"
            else:
                status = "added"

            rec[ver_key] = ip_str
            rec["last_seen"] = now
            rec["expires_at"] = expires_at
            if status != "unchanged" or "updated_at" not in rec:
                rec["updated_at"] = now
            if note:
                rec["note"] = note[:64]
            self.clients[client_id] = rec

            removed_old: str | None = None
            if old_ip and old_ip != ip_str:
                if not self._ip_in_use_by_others_locked(old_ip, ver_key, client_id):
                    try:
                        self.nft.delete_ip(old_ip)
                        removed_old = old_ip
                    except Exception as e:
                        log.error("Failed to remove old IP %s for %s: %s", old_ip, client_id, e)

            self._save_locked()

        log.info(
            "knock client=%s status=%s ip=%s previous=%s removed_old=%s",
            client_id,
            status,
            ip_str,
            old_ip,
            removed_old,
        )
        return {
            "ok": True,
            "status": status,
            "client_id": client_id,
            "ip": ip_str,
            "ip_version": addr.version,
            "previous_ip": old_ip,
            "removed_previous": bool(removed_old),
            "updated_at": rec["updated_at"],
            "expires_at": expires_at,
            "ttl_seconds": ttl,
        }

    def revoke(self, client_id: str) -> dict[str, Any]:
        self.cleanup_expired()
        removed_ips: list[str] = []
        with self.lock:
            rec = self.clients.get(client_id)
            if not rec:
                return {
                    "ok": True,
                    "status": "not_found",
                    "client_id": client_id,
                    "removed_ips": [],
                }
            for ver_key in ("v4", "v6"):
                old_ip = rec.get(ver_key)
                if old_ip:
                    if not self._ip_in_use_by_others_locked(old_ip, ver_key, client_id):
                        try:
                            self.nft.delete_ip(old_ip)
                        except Exception as e:
                            log.error("Failed to delete IP %s on revoke: %s", old_ip, e)
                    removed_ips.append(old_ip)
            del self.clients[client_id]
            self._save_locked()

        log.info("revoke client=%s removed_ips=%s", client_id, removed_ips)
        return {
            "ok": True,
            "status": "revoked",
            "client_id": client_id,
            "removed_ips": removed_ips,
        }

    def snapshot(self, requester_ip: str) -> dict[str, Any]:
        self.cleanup_expired()
        now = int(time.time())
        with self.lock:
            clients_list = []
            for cid, rec in sorted(self.clients.items()):
                exp = int(rec.get("expires_at", 0))
                clients_list.append(
                    {
                        "client_id": cid,
                        "v4": rec.get("v4"),
                        "v6": rec.get("v6"),
                        "updated_at": rec.get("updated_at"),
                        "last_seen": rec.get("last_seen"),
                        "expires_at": exp,
                        "ttl_remaining": max(0, exp - now) if exp > 0 else None,
                        "note": rec.get("note", ""),
                    }
                )
        return {
            "ok": True,
            "server_time": now,
            "requester_ip": requester_ip,
            "dynamic": {
                "v4": self.nft.list_set(self.cfg["dyn_set_v4"]),
                "v6": self.nft.list_set(self.cfg["dyn_set_v6"]),
                "clients": clients_list,
            },
            "static": {
                "v4": self.nft.list_set(self.cfg["static_set_v4"]),
                "v6": self.nft.list_set(self.cfg["static_set_v6"]),
                "tcp_ports": self.nft.list_set(self.cfg["tcp_ports_set"]),
                "udp_ports": self.nft.list_set(self.cfg["udp_ports_set"]),
            },
        }


class SecurityGuard:
    def __init__(self, cfg: dict[str, Any]):
        self.secret = str(cfg["secret"]).encode("utf-8")
        self.max_skew = int(cfg.get("max_skew_seconds", 120))
        self.max_failures = int(cfg.get("rate_limit_max_failures", 5))
        self.ban_seconds = int(cfg.get("rate_limit_ban_seconds", 600))
        self.lock = threading.Lock()
        self.failures: dict[str, list[float]] = {}
        self.banned_until: dict[str, float] = {}
        self.seen_nonces: dict[str, float] = {}

    def is_banned(self, ip_str: str, is_local: bool) -> bool:
        if is_local:
            return False
        now = time.time()
        with self.lock:
            until = self.banned_until.get(ip_str, 0.0)
            if until > now:
                return True
            if until:
                del self.banned_until[ip_str]
        return False

    def record_failure(self, ip_str: str, is_local: bool) -> None:
        if is_local:
            return
        now = time.time()
        with self.lock:
            hist = [t for t in self.failures.get(ip_str, []) if now - t < self.ban_seconds]
            hist.append(now)
            self.failures[ip_str] = hist
            if len(hist) >= self.max_failures:
                self.banned_until[ip_str] = now + self.ban_seconds
                self.failures[ip_str] = []
                log.warning("Rate-limited IP %s for %ds after repeated auth failures", ip_str, self.ban_seconds)

    def verify(self, method: str, path: str, headers: Any) -> tuple[bool, str, str]:
        client_id = (headers.get("X-Client-Id") or "").strip()
        ts_raw = (headers.get("X-Timestamp") or "").strip()
        nonce = (headers.get("X-Nonce") or "").strip()
        sig = (headers.get("X-Signature") or "").strip().lower()

        if not CLIENT_ID_RE.match(client_id):
            return False, "", "invalid client_id"
        if not NONCE_RE.match(nonce):
            return False, "", "invalid nonce"
        if not re.fullmatch(r"\d{9,12}", ts_raw):
            return False, "", "invalid timestamp"
        if not re.fullmatch(r"[0-9a-f]{64}", sig):
            return False, "", "invalid signature format"

        now = time.time()
        ts = int(ts_raw)
        if abs(now - ts) > self.max_skew:
            return False, "", "timestamp skew exceeded"

        msg = f"{method.upper()}\n{path}\n{client_id}\n{ts_raw}\n{nonce}".encode("utf-8")
        expected = hmac.new(self.secret, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return False, "", "signature mismatch"

        with self.lock:
            # Prune expired nonces
            cutoff = now - (self.max_skew * 2)
            if len(self.seen_nonces) > 2000:
                self.seen_nonces = {k: v for k, v in self.seen_nonces.items() if v > cutoff}
            nonce_key = f"{client_id}:{nonce}"
            if nonce_key in self.seen_nonces and self.seen_nonces[nonce_key] > cutoff:
                return False, "", "replayed nonce"
            self.seen_nonces[nonce_key] = now

        return True, client_id, "ok"


class KnockHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], cfg: dict[str, Any], state: WhitelistState, guard: SecurityGuard):
        super().__init__(server_address, handler_cls)
        self.cfg = cfg
        self.state = state
        self.guard = guard


class KnockRequestHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        # Keep logs clean and structured via logging module
        return

    def _get_peer_ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        raw = self.client_address[0]
        peer = normalize_ip(raw)
        if self.server.cfg.get("trust_proxy_ip") and peer.is_loopback:
            xff = self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For", "").split(",")[0]
            if xff.strip():
                try:
                    return normalize_ip(xff.strip())
                except ValueError:
                    pass
        return peer

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_404(self) -> None:
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"Not Found")

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > 4096:
            return {}
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _handle(self, method: str) -> None:
        path = urlparse(self.path).path
        if path not in ("/api/knock", "/api/revoke", "/api/whitelist"):
            self._send_404()
            return

        peer = self._get_peer_ip()
        peer_str = str(peer)
        is_local = is_non_public_ip(peer)

        if self.server.guard.is_banned(peer_str, is_local):
            self._send_404()
            return

        ok, client_id, reason = self.server.guard.verify(method, path, self.headers)
        if not ok:
            self.server.guard.record_failure(peer_str, is_local)
            log.warning("Auth rejected ip=%s method=%s path=%s reason=%s", peer_str, method, path, reason)
            self._send_404()
            return

        try:
            if method == "POST" and path == "/api/knock":
                body = self._read_json_body()
                if is_local:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "status": "lan_ignored",
                            "client_id": client_id,
                            "ip": peer_str,
                            "message": "Source IP is private/LAN; dynamic whitelist unchanged.",
                        },
                    )
                    return
                note = str(body.get("note", ""))
                res = self.server.state.knock(client_id, peer, note=note)
                self._send_json(200, res)
                return

            if method == "POST" and path == "/api/revoke":
                res = self.server.state.revoke(client_id)
                self._send_json(200, res)
                return

            if method == "GET" and path == "/api/whitelist":
                res = self.server.state.snapshot(peer_str)
                self._send_json(200, res)
                return

            self._send_404()
        except Exception as e:
            log.exception("Internal error handling %s %s: %s", method, path, e)
            self._send_json(500, {"ok": False, "error": "internal_error"})

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")


def start_cleanup_loop(state: WhitelistState, stop_event: threading.Event) -> threading.Thread:
    def _loop() -> None:
        while not stop_event.wait(60):
            try:
                state.cleanup_expired()
            except Exception as e:
                log.error("Cleanup loop error: %s", e)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t


def main() -> int:
    parser = argparse.ArgumentParser(description="NAS dynamic nftables whitelist knock daemon")
    parser.add_argument("-c", "--config", default=DEFAULT_CONFIG_PATH, help="Path to config.json")
    parser.add_argument("--restore", action="store_true", help="Restore non-expired dynamic IPs into nftables and exit")
    parser.add_argument("--status", action="store_true", help="Print current dynamic whitelist status JSON and exit")
    args = parser.parse_args()

    cfg = load_config(args.config)
    nft = NftManager(cfg)
    state = WhitelistState(cfg, nft)

    if args.restore:
        restored = state.restore_to_nft()
        log.info("Restored dynamic whitelist to nftables: %s", restored)
        return 0

    if args.status:
        print(json.dumps(state.snapshot("127.0.0.1"), indent=2, ensure_ascii=False))
        return 0

    # Ensure existing valid dynamic IPs are loaded into nftables on daemon start
    try:
        restored = state.restore_to_nft()
        if restored["v4"] or restored["v6"]:
            log.info("Restored active dynamic IPs on startup: %s", restored)
    except Exception as e:
        log.warning("Startup restore warning (nftables may not be ready yet): %s", e)

    guard = SecurityGuard(cfg)
    host = cfg["listen_host"]
    port = int(cfg["listen_port"])
    httpd = KnockHTTPServer((host, port), KnockRequestHandler, cfg, state, guard)

    tls_cert = str(cfg.get("tls_cert") or "").strip()
    tls_key = str(cfg.get("tls_key") or "").strip()
    proto = "http"
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        proto = "https"

    stop_event = threading.Event()
    start_cleanup_loop(state, stop_event)

    def _shutdown(signum: int, _frame: Any) -> None:
        log.info("Received signal %s, shutting down...", signum)
        stop_event.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    log.info("nas-ip-knock listening on %s://%s:%d (ttl=%ds)", proto, host, port, int(cfg["ttl_seconds"]))
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
