"""LanGuard web API - the separate Flask deliverable.

Exposes the same engine the desktop app uses, so a browser (including the React dashboard) can
read the inventory and findings. Destructive actions are deliberately narrow:

* Blocking/port-closing is gated behind BOTH a raised privilege check AND a shared token, so a
  page loaded in a browser cannot silently firewall someone's device.
* No endpoint accepts an arbitrary command. Nothing shells out to anything user-supplied.

Run:  python -m languard.server --port 8551 [--token SECRET]
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from languard.block import BlockError, FirewallBlocker, NotElevated, is_elevated  # noqa: E402
from languard.core import APP, VERSION, Inventory, NoLANSuitable, app_dir, pick_lan  # noqa: E402
from languard.pause import PauseError, PauseManager, PrivilegeError, RefusedTarget  # noqa: E402
from languard.scanner import SEVERITY_ORDER, Scanner  # noqa: E402

# Loopback only by default. Binding this to 0.0.0.0 would expose a device-blocking API to the
# whole LAN, which is exactly the thing this tool is meant to be careful about.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8551


def create_app(token: str | None = None) -> Flask:
    app = Flask(APP)
    app.config["LG_TOKEN"] = token or os.environ.get("LANGUARD_TOKEN") or secrets.token_urlsafe(18)
    app.config["LG_STATE"] = {"devices": [], "findings": [], "last_scan": None}
    app.config["LG_LOCK"] = threading.Lock()

    # -- helpers -------------------------------------------------------

    def require_token() -> bool:
        """Every mutating call needs the token. Read-only calls do not."""
        supplied = request.headers.get("X-LanGuard-Token", "")
        return secrets.compare_digest(supplied, app.config["LG_TOKEN"])

    def lan_or_error():
        try:
            return pick_lan(), None
        except NoLANSuitable as exc:
            return None, str(exc)

    # -- read-only -----------------------------------------------------

    @app.get("/api/health")
    def health():
        lan, err = lan_or_error()
        return jsonify({
            "app": APP,
            "version": VERSION,
            "elevated": is_elevated(),
            "lan": None if not lan else {
                "address": lan.address, "prefix": lan.prefix,
                "gateway": lan.gateway, "name": lan.description,
                "network": str(lan.network),
            },
            "lan_error": err,
        })

    @app.get("/api/devices")
    def devices():
        inv = Inventory()
        items = []
        for d in inv.all():
            items.append({
                "ip": d.ip, "mac": d.mac, "vendor": d.vendor, "state": d.state,
                "first_seen": d.first_seen, "last_seen": d.last_seen,
                "risk": d.risk, "open_ports": d.open_ports, "notes": d.notes,
            })
        counts = {}
        for d in items:
            counts[d["state"]] = counts.get(d["state"], 0) + 1
        return jsonify({"devices": items, "counts": counts, "total": len(items)})

    @app.get("/api/findings")
    def findings():
        return jsonify({"findings": app.config["LG_STATE"]["findings"],
                        "last_scan": app.config["LG_STATE"]["last_scan"]})

    @app.get("/api/blocks")
    def blocks():
        fb = FirewallBlocker()
        return jsonify({"blocks": [b.to_dict() for b in fb.active()],
                        "elevated": is_elevated()})

    @app.get("/api/audit")
    def audit():
        p = app_dir() / "audit.jsonl"
        if not p.exists():
            return jsonify({"records": []})
        limit = min(int(request.args.get("limit", 100)), 1000)
        records = []
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return jsonify({"records": records})

    # -- actions -------------------------------------------------------

    @app.post("/api/scan")
    def scan():
        """Synchronous by default so the response carries its own result.

        A background job would need a polling endpoint, and a dashboard that shows a spinner
        with no way to tell a slow scan from a stuck one is worse than waiting.
        """
        if not require_token():
            return jsonify({"error": "missing or wrong X-LanGuard-Token"}), 401
        lan, err = lan_or_error()
        if not lan:
            return jsonify({"error": err}), 409
        port_scan = request.json.get("port_scan", True) if request.is_json else True
        with app.config["LG_LOCK"]:
            sc = Scanner(lan, Inventory())
            devs, finds = sc.run(sweep=True, port_scan=port_scan)
            app.config["LG_STATE"]["findings"] = [f.to_dict() for f in finds]
            app.config["LG_STATE"]["last_scan"] = datetime.now(timezone.utc).isoformat()
        return jsonify({"devices": len(devs), "findings": len(finds)})

    @app.post("/api/block")
    def block():
        if not require_token():
            return jsonify({"error": "missing or wrong X-LanGuard-Token"}), 401
        body = request.get_json(silent=True) or {}
        ip = (body.get("ip") or "").strip()
        ports = body.get("ports") or []
        if not ip:
            return jsonify({"error": "ip is required"}), 400
        try:
            fb = FirewallBlocker()
            b = fb.block(ip, [int(p) for p in ports],
                         direction=body.get("direction", "both"),
                         reason=body.get("reason", "via API"))
        except NotElevated as exc:
            return jsonify({"error": str(exc), "needs_elevation": True}), 403
        except (BlockError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"blocked": b.to_dict()})

    @app.post("/api/unblock")
    def unblock():
        if not require_token():
            return jsonify({"error": "missing or wrong X-LanGuard-Token"}), 401
        body = request.get_json(silent=True) or {}
        ip = (body.get("ip") or "").strip()
        if not ip:
            return jsonify({"error": "ip is required"}), 400
        try:
            removed = FirewallBlocker().unblock(ip)
        except BlockError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"removed": removed})

    @app.post("/api/pause")
    def pause():
        if not require_token():
            return jsonify({"error": "missing or wrong X-LanGuard-Token"}), 401
        body = request.get_json(silent=True) or {}
        ip = (body.get("ip") or "").strip()
        minutes = int(body.get("minutes", 30))
        lan, err = lan_or_error()
        if not lan:
            return jsonify({"error": err}), 409
        pm = PauseManager(lan)
        try:
            p = pm.pause(ip, minutes=minutes, reason="via API")
        except RefusedTarget as exc:
            return jsonify({"error": str(exc)}), 400
        except PrivilegeError as exc:
            return jsonify({"error": str(exc), "needs_elevation": True}), 403
        except PauseError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"paused": p.to_dict()})

    @app.get("/")
    def index():
        return jsonify({
            "app": APP, "version": VERSION,
            "endpoints": ["/api/health", "/api/devices", "/api/findings", "/api/blocks",
                          "/api/audit", "POST /api/scan", "POST /api/block",
                          "POST /api/unblock", "POST /api/pause"],
            "note": "Mutating endpoints need the X-LanGuard-Token header.",
        })

    return app


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="languard-server")
    ap.add_argument("--host", default=DEFAULT_HOST,
                    help=f"bind address (default {DEFAULT_HOST}; binding 0.0.0.0 exposes a "
                         "device-blocking API to the LAN)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--token", default=None, help="shared token for mutating calls")
    args = ap.parse_args(argv)

    app = create_app(args.token)
    token = app.config["LG_TOKEN"]
    print(f"  {APP} API on http://{args.host}:{args.port}")
    print(f"  token: {token}")
    print("  put it in an X-LanGuard-Token header for POST calls")
    if args.host not in ("127.0.0.1", "localhost"):
        print("  WARNING: bound to a non-loopback address; anyone on the LAN can read this API")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
