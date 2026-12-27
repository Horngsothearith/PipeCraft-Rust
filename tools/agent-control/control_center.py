#!/usr/bin/env python3
"""PipeCraft Control Center — web management console for Windows and Linux agents.

Runs on its own operator-facing listener, completely separate from the agent
polling port in control.py. Shares the same control ledger via control.Ledger
without altering the database schema or exposing admin operations to agents.
"""

import argparse
import hashlib
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlparse

import control
import log_store
import update_check


UI_DIR = Path(__file__).resolve().parent / "ui"
SESSION_COOKIE = "pipecraft_cc_session"
SESSION_TTL_SECONDS = 8 * 3600
MAX_ADMIN_BODY = 4 * 1024 * 1024  # Allows pushing signed artifact bundles and PEM certs.
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


def read_token(path):
    token = Path(path).read_bytes().decode("utf-8-sig").removesuffix("\n").removesuffix("\r")
    control.check(control.matches(control.TOKEN, token), "invalid_token")
    return token


def parse_pem_cert(pem_text):
    control.check(isinstance(pem_text, str) and len(pem_text) <= 32768, "invalid_certificate")
    pem = pem_text.strip()
    control.check(pem.count("-----BEGIN CERTIFICATE-----") == 1, "expected_one_certificate")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_verify_locations(cadata=pem)
        return ssl.PEM_cert_to_DER_cert(pem)
    except (ssl.SSLError, ValueError):
        raise control.Error(400, "invalid_certificate")


def safe_agent_row(row, *, now=None, online_window=30):
    last_seen = row["last_seen"]
    online = bool(
        row["enabled"]
        and row["runtime"] is not None
        and last_seen is not None
        and now is not None
        and (now - last_seen) <= online_window
    )
    keys = row.keys()
    cpu_x10 = row["cpu_pct_x10"] if "cpu_pct_x10" in keys else None
    ram_used = row["ram_used_mb"] if "ram_used_mb" in keys else None
    ram_total = row["ram_total_mb"] if "ram_total_mb" in keys else None
    load_x100 = row["load_1m_x100"] if "load_1m_x100" in keys else None
    cores = row["cpu_cores"] if "cpu_cores" in keys else None
    metrics_at = row["metrics_at"] if "metrics_at" in keys else None
    has_metrics = any(v is not None for v in (cpu_x10, ram_used, ram_total, load_x100, cores, metrics_at))
    metrics = None
    if has_metrics:
        metrics = {
            "cpu_pct": round(cpu_x10 / 10.0, 1) if cpu_x10 is not None else None,
            "ram_used_mb": int(ram_used) if ram_used is not None else None,
            "ram_total_mb": int(ram_total) if ram_total is not None else None,
            "ram_pct": round(ram_used * 100.0 / ram_total, 1) if (ram_used is not None and ram_total) else None,
            "load_1m": round(load_x100 / 100.0, 2) if load_x100 is not None else None,
            "cpu_cores": int(cores) if cores is not None else None,
            "updated_at": int(metrics_at) if metrics_at is not None else None,
        }
    return {
        "agent": row["agent"],
        "tenant": row["tenant"],
        "environment": row["environment"],
        "pool": row["pool"],
        "auth": row["auth"],
        "enabled": bool(row["enabled"]),
        "draining": bool(row["draining"]),
        "weight": row["weight"],
        "last_seen": int(last_seen) if last_seen is not None else None,
        "online": online,
        "dispatched_count": row["dispatched_count"],
        "volume": row["volume"],
        "os": row["os"],
        "arch": row["arch"],
        "runtime": row["runtime"],
        "runtimes": control.parse_runtimes(row["runtimes_json"]),
        "binding": row["binding"],
        "metrics": metrics,
    }


def safe_schedule_row(row):
    return {
        "schedule_id": row["schedule_id"],
        "tenant": row["tenant"],
        "environment": row["environment"],
        "pool": row["pool"],
        "digest": row["digest"],
        "binding": row["binding"],
        "os": row["os"],
        "first_due": row["first_due"],
        "next_due": row["next_due"],
        "every_seconds": row["every_seconds"],
        "enabled": bool(row["enabled"]),
    }


def safe_job_row(row):
    return {
        "job_id": row["job_id"],
        "name": row["name"],
        "digest": row["digest"],
        "tenant": row["tenant"],
        "environment": row["environment"],
        "pool": row["pool"],
        "binding": row["binding"],
        "os": row["os"],
        "description": row["description"],
        "created_at": row["created_at"],
    }


def safe_run_row(row):
    return {
        "run_id": row["run_id"],
        "tenant": row["tenant"],
        "environment": row["environment"],
        "pool": row["pool"],
        "digest": row["digest"],
        "binding": row["binding"],
        "os": row["os"],
        "runtime": row["runtime"],
        "due": row["due"],
        "schedule_id": row["schedule_id"],
        "state": row["state"],
        "attempt": row["attempt"],
        "owner": row["owner"],
        "volume": row["volume"],
        "expires": row["expires"],
        "code": row["code"],
        "error_message": row["error_message"] if "error_message" in row.keys() else None,
    }


OPERATOR_PRINCIPAL = {
    "kind": "operator",
    "username": "operator",
    "display_name": "Operator",
    "email": "",
    "role_id": "admin",
    "role_name": "Administrator",
    "permissions": list(control.ROLE_PERMISSIONS),
    "tenant": "demo",
    "environment": "qa",
    "pool": "default",
    "binding": "v1",
}


class SessionStore:
    """In-memory operator and user sessions with per-session CSRF tokens."""

    def __init__(self, admin_token_hash, clock=time.time):
        self._admin_hash = admin_token_hash
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions = {}
        self._login_windows = {}

    @property
    def named_only(self):
        return self._admin_hash is None

    def admit_login(self, source):
        if not self.named_only:
            return
        # Bound work before a password check or a ledger transaction. Use the
        # actual peer, never a caller-supplied forwarding header.
        now = self._clock()
        with self._lock:
            for key in list(self._login_windows):
                if self._login_windows[key][0] <= now:
                    del self._login_windows[key]
            control.check(source in self._login_windows or len(self._login_windows) < 2048,
                          "login_rate_limited", 429)
            until, count = self._login_windows.get(source, (now + 60, 0))
            control.check(count < 20, "login_rate_limited", 429)
            self._login_windows[source] = until, count + 1

    def verify_admin_token(self, token):
        if self.named_only or not isinstance(token, str) or not control.matches(control.TOKEN, token):
            return False
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        return hmac.compare_digest(self._admin_hash, digest)

    def create(self, principal_key="operator"):
        now = self._clock()
        sid = secrets.token_hex(32)
        csrf = secrets.token_hex(24)
        with self._lock:
            self._prune(now)
            if len(self._sessions) >= 64:
                oldest = min(self._sessions, key=lambda k: self._sessions[k][1])
                self._sessions.pop(oldest, None)
            maximum = now + SESSION_TTL_SECONDS
            expires = now + 1800 if self.named_only else maximum
            self._sessions[sid] = (csrf, expires, principal_key, maximum)
        return sid, csrf

    def get_session(self, sid):
        if not isinstance(sid, str) or len(sid) != 64:
            return None
        now = self._clock()
        with self._lock:
            entry = self._sessions.get(sid)
            if not entry:
                return None
            csrf, expires, principal_key, maximum = entry
            if expires <= now:
                self._sessions.pop(sid, None)
                return None
            expires = min(now + 1800, maximum) if self.named_only else now + SESSION_TTL_SECONDS
            self._sessions[sid] = (csrf, expires, principal_key, maximum)
            return csrf, principal_key

    def get(self, sid):
        entry = self.get_session(sid)
        return entry[0] if entry else None

    def revoke(self, sid):
        with self._lock:
            self._sessions.pop(sid, None)

    def revoke_user(self, username):
        key = f"user:{username}"
        with self._lock:
            dead = [sid for sid, entry in self._sessions.items() if entry[2] == key]
            for sid in dead:
                self._sessions.pop(sid, None)

    def _prune(self, now):
        expired = [k for k, entry in self._sessions.items() if entry[1] <= now]
        for k in expired:
            self._sessions.pop(k, None)


class ControlCenterService:
    """Read/write orchestration on top of control.Ledger."""

    def __init__(self, ledger, *, allow_dev_tokens=False, update_checker=None):
        self.ledger = ledger
        self.allow_dev_tokens = allow_dev_tokens and not ledger.private_mode
        self.update_checker = (
            update_checker
            if update_checker is not None
            else update_check.UpdateChecker(enabled=False)
        )

    def _open_readonly_or_tick(self):
        # Advance leases and due schedules so dashboard reads stay fresh even when
        # control.py serve is not running in parallel.
        return self.ledger.transaction()

    def overview(self):
        with self._open_readonly_or_tick() as (db, now):
            control.tick(db, now, self.ledger.attempts)
            pool_policies = {
                (r["tenant"], r["environment"], r["pool"]): {
                    "strategy": r["strategy"],
                    "grace_seconds": r["grace_seconds"],
                    "online_window_seconds": r["online_window_seconds"],
                }
                for r in db.execute("SELECT * FROM pools")
            }
            agent_rows = db.execute("SELECT * FROM agents ORDER BY agent").fetchall()
            agents = []
            for r in agent_rows:
                pol = pool_policies.get((r["tenant"], r["environment"], r["pool"]))
                ow = pol["online_window_seconds"] if pol else 30
                agents.append(safe_agent_row(r, now=now, online_window=ow))
            runs = [safe_run_row(r) for r in db.execute(
                "SELECT * FROM runs ORDER BY due DESC, rowid DESC LIMIT 200"
            )]
            schedules = [safe_schedule_row(r) for r in db.execute(
                "SELECT * FROM schedules ORDER BY schedule_id"
            )]
            jobs = [safe_job_row(r) for r in db.execute(
                "SELECT * FROM jobs ORDER BY name, job_id"
            )]
            artifacts = control.catalog_rows(db)
            events = [dict(r) for r in db.execute(
                "SELECT * FROM events ORDER BY seq DESC LIMIT 25"
            )]
            state_counts = {s: 0 for s in ("queued", "running", "committing", "done", "failed", "cancelled")}
            for row in db.execute("SELECT state, COUNT(*) AS n FROM runs GROUP BY state"):
                state_counts[row["state"]] = row["n"]
            queued_by_pool = {}
            for row in db.execute(
                "SELECT tenant, environment, pool, COUNT(*) AS n FROM runs WHERE state='queued' GROUP BY tenant, environment, pool"
            ):
                queued_by_pool[(row["tenant"], row["environment"], row["pool"])] = row["n"]
            done_by_agent = {}
            for row in db.execute(
                "SELECT owner, COUNT(*) AS n FROM runs WHERE state='done' AND owner IS NOT NULL GROUP BY owner"
            ):
                done_by_agent[row["owner"]] = row["n"]
            active_by_agent = {}
            for row in db.execute(
                "SELECT owner, run_id, state, attempt, expires FROM runs WHERE state IN ('running','committing')"
            ):
                active_by_agent[row["owner"]] = {
                    "run_id": row["run_id"],
                    "state": row["state"],
                    "attempt": row["attempt"],
                    "expires": row["expires"],
                }
            users_total = db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
            roles_total = db.execute("SELECT COUNT(*) AS n FROM roles").fetchone()["n"]

        for agent in agents:
            agent["active_run"] = active_by_agent.get(agent["agent"])
            agent["done_count"] = done_by_agent.get(agent["agent"], 0)

        pools = {}
        for agent in agents:
            scope_tuple = (agent["tenant"], agent["environment"], agent["pool"])
            key = f"{agent['tenant']}/{agent['environment']}/{agent['pool']}"
            pol = pool_policies.get(scope_tuple, {
                "strategy": "least_loaded",
                "grace_seconds": 5,
                "online_window_seconds": 30,
            })
            entry = pools.setdefault(key, {
                "scope": key,
                "tenant": agent["tenant"],
                "environment": agent["environment"],
                "pool": agent["pool"],
                "strategy": pol["strategy"],
                "grace_seconds": pol["grace_seconds"],
                "online_window_seconds": pol["online_window_seconds"],
                "queued_runs": queued_by_pool.get(scope_tuple, 0),
                "total": 0,
                "enabled": 0,
                "online": 0,
                "draining": 0,
                "registered": 0,
                "windows": 0,
                "linux": 0,
                "busy": 0,
                "total_weight": 0,
                "total_dispatched": 0,
                "bindings": set(),
                "workers": [],
            })
            entry["total"] += 1
            if agent["enabled"]:
                entry["enabled"] += 1
                if not agent["draining"]:
                    entry["total_weight"] += agent["weight"]
            if agent["online"]:
                entry["online"] += 1
            if agent["draining"]:
                entry["draining"] += 1
            if agent["runtime"]:
                entry["registered"] += 1
            if agent["os"] == "windows":
                entry["windows"] += 1
            elif agent["os"] == "linux":
                entry["linux"] += 1
            if agent["active_run"]:
                entry["busy"] += 1
            entry["total_dispatched"] += agent["dispatched_count"]
            if agent["binding"]:
                entry["bindings"].add(agent["binding"])
            entry["workers"].append({
                "agent": agent["agent"],
                "os": agent["os"],
                "weight": agent["weight"],
                "draining": agent["draining"],
                "online": agent["online"],
                "enabled": agent["enabled"],
                "dispatched_count": agent["dispatched_count"],
                "busy": bool(agent["active_run"]),
                "metrics": agent["metrics"],
            })

        pool_list = []
        for entry in sorted(pools.values(), key=lambda x: x["scope"]):
            entry["bindings"] = sorted(entry["bindings"])
            pool_list.append(entry)

        online_cpu = [
            a["metrics"]["cpu_pct"]
            for a in agents
            if a["online"] and a["metrics"] and a["metrics"]["cpu_pct"] is not None
        ]
        online_ram = [
            (a["metrics"]["ram_used_mb"], a["metrics"]["ram_total_mb"])
            for a in agents
            if a["online"]
            and a["metrics"]
            and a["metrics"]["ram_used_mb"] is not None
            and a["metrics"]["ram_total_mb"] is not None
        ]
        fleet_cpu_pct = round(sum(online_cpu) / len(online_cpu), 1) if online_cpu else None
        fleet_ram_used_mb = sum(used for used, _ in online_ram) if online_ram else None
        fleet_ram_total_mb = sum(total for _, total in online_ram) if online_ram else None
        fleet_ram_pct = (
            round(fleet_ram_used_mb * 100.0 / fleet_ram_total_mb, 1)
            if fleet_ram_total_mb
            else None
        )

        return {
            "server_time": int(now),
            "allow_dev_tokens": self.allow_dev_tokens,
            "private_registry": self.ledger.private_mode,
            "lease_seconds": self.ledger.lease,
            "max_attempts": self.ledger.attempts,
            "logging": self.ledger.log_sink.overview_summary(),
            "updates": self.update_checker.summary(),
            "summary": {
                "agents_total": len(agents),
                "agents_enabled": sum(1 for a in agents if a["enabled"]),
                "agents_online": sum(1 for a in agents if a["online"]),
                "agents_draining": sum(1 for a in agents if a["enabled"] and a["draining"]),
                "agents_registered": sum(1 for a in agents if a["enabled"] and a["runtime"]),
                "agents_windows": sum(1 for a in agents if a["enabled"] and a["os"] == "windows"),
                "agents_linux": sum(1 for a in agents if a["enabled"] and a["os"] == "linux"),
                "fleet_cpu_pct": fleet_cpu_pct,
                "fleet_ram_used_mb": fleet_ram_used_mb,
                "fleet_ram_total_mb": fleet_ram_total_mb,
                "fleet_ram_pct": fleet_ram_pct,
                "schedules_total": len(schedules),
                "schedules_enabled": sum(1 for s in schedules if s["enabled"]),
                "jobs_total": len(jobs),
                "artifacts_total": len(artifacts),
                "users_total": users_total,
                "roles_total": roles_total,
                "runs_by_state": state_counts,
                "runs_total": sum(state_counts.values()),
            },
            "pools": pool_list,
            "agents": agents,
            "jobs": jobs,
            "artifacts": artifacts,
            "recent_runs": runs[:25],
            "schedules": schedules,
            "recent_events": events,
        }

    def get_updates(self):
        return self.update_checker.snapshot()

    def check_updates(self):
        return self.update_checker.check_now()

    def list_jobs(self):
        with self._open_readonly_or_tick() as (db, now):
            rows = db.execute("SELECT * FROM jobs ORDER BY name, job_id").fetchall()
            return {"server_time": int(now), "jobs": [safe_job_row(r) for r in rows]}

    def list_artifacts(self):
        control.check(not self.ledger.private_mode, "not_found", 404)
        with self._open_readonly_or_tick() as (db, now):
            rows = db.execute("SELECT * FROM artifacts ORDER BY created_at DESC, digest").fetchall()
            return {"server_time": int(now), "private_registry": False,
                    "artifacts": [control.safe_artifact_row(r) for r in rows]}

    def authority_status(self):
        control.check(self.ledger.private_mode, "not_found", 404)
        with self.ledger.transaction(operation="inspect") as (db, now):
            authority = getattr(db, "authority", None) or {}
            pinned_volumes = db.execute(
                "SELECT COUNT(*) AS n FROM agents WHERE volume IS NOT NULL"
            ).fetchone()["n"]
            committing_runs = db.execute(
                "SELECT COUNT(*) AS n FROM runs WHERE state='committing'"
            ).fetchone()["n"]
            expiring_approvals_7d = db.execute(
                "SELECT COUNT(*) AS n FROM release_catalog WHERE enabled=1 AND expires<=?",
                (now + 7 * 86400,),
            ).fetchone()["n"]
            return {
                "production": authority.get("authority_id") is not None,
                "held": bool(authority.get("held", False)),
                "restore_pending": bool(authority.get("restore_pending", False)),
                "pinned_volumes": int(pinned_volumes),
                "committing_runs": int(committing_runs),
                "expiring_approvals_7d": int(expiring_approvals_7d),
            }

    def revoke_release(self, body):
        control.check(self.ledger.private_mode, "not_found", 404)
        control.check(isinstance(body, dict))
        tenant = control.identifier(body.get("tenant"))
        environment = control.identifier(body.get("environment"))
        pool = control.identifier(body.get("pool"))
        binding = control.identifier(body.get("binding"))
        release_id = control.identifier(body.get("release_id"))
        with self.ledger.transaction() as (db, now):
            result = db.execute(
                """UPDATE release_catalog SET enabled=0
                   WHERE tenant=? AND environment=? AND pool=? AND binding=? AND release_id=?""",
                (tenant, environment, pool, binding, release_id),
            )
            control.check(result.rowcount, "not_found", 404)
            control.event(db, now, "release_revoked", resource=release_id, details={"binding": binding})
            return {"revoked": True, "release_id": release_id, "binding": binding}

    def get_artifact(self, digest):
        control.check(not self.ledger.private_mode, "not_found", 404)
        control.check(control.matches(control.DIGEST, digest), "invalid_digest")
        with self._open_readonly_or_tick() as (db, now):
            row = db.execute("SELECT * FROM artifacts WHERE digest=?", (digest,)).fetchone()
            control.check(row is not None, "not_found", 404)
            return {"server_time": int(now), "artifact": control.safe_artifact_row(row)}

    def read_artifact_file(self, digest, filename):
        control.check(not self.ledger.private_mode, "not_found", 404)
        control.check(control.matches(control.DIGEST, digest), "invalid_digest")
        with self._open_readonly_or_tick() as (db, _):
            row = db.execute("SELECT rel_path FROM artifacts WHERE digest=?", (digest,)).fetchone()
            rel = row["rel_path"] if row is not None else None
        return control.read_artifact_file(self.ledger.path, digest, filename, rel_path=rel)

    def push_artifact(self, body):
        control.check(not self.ledger.private_mode, "private_registry_required", 403)
        control.check(isinstance(body, dict))
        proj = body.get("project_flow_json")
        rel = body.get("release_json")
        app = body.get("approval_json")
        conns = body.get("connections_json")
        name = body.get("name", "")
        version = body.get("version", "")
        control.check(isinstance(proj, str) and isinstance(rel, str), "invalid_artifact")
        control.check(app is None or isinstance(app, str), "invalid_artifact")
        control.check(conns is None or isinstance(conns, str), "invalid_artifact")
        control.check(isinstance(name, str), "invalid_name")
        control.check(isinstance(version, str), "invalid_version")
        with self.ledger.transaction() as (db, now):
            return control.validate_and_store_artifact(
                db,
                self.ledger.path,
                now,
                proj.encode("utf-8"),
                rel.encode("utf-8"),
                app.encode("utf-8") if app is not None else None,
                name=name,
                connections_bytes=conns.encode("utf-8") if conns is not None else None,
                version=version,
            )

    def register_job(self, body):
        control.check(isinstance(body, dict))
        job_id = control.identifier(body.get("job_id"))
        name = body.get("name", "")
        control.check(isinstance(name, str) and 1 <= len(name.strip()) <= 120, "invalid_name")
        desc = body.get("description", "")
        control.check(isinstance(desc, str) and len(desc.strip()) <= 400, "invalid_description")
        digest = body.get("digest")
        control.check(control.matches(control.DIGEST, digest), "invalid_digest")
        tenant = control.identifier(body.get("tenant", "demo"))
        environment = control.identifier(body.get("environment", "qa"))
        pool = control.identifier(body.get("pool", "default"))
        binding = control.identifier(body.get("binding", "v1"))
        os_name = body.get("os", "any")
        control.check(os_name in ("any", *control.OS_NAMES), "invalid_os")
        with self.ledger.transaction() as (db, now):
            control.catalog_entry(db, {"tenant": tenant, "environment": environment, "pool": pool,
                                       "binding": binding, "digest": digest}, now)
            db.execute(
                """INSERT INTO jobs(job_id,name,digest,tenant,environment,pool,binding,os,description,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(job_id) DO UPDATE SET
                   name=excluded.name, digest=excluded.digest, tenant=excluded.tenant,
                   environment=excluded.environment, pool=excluded.pool,
                   binding=excluded.binding, os=excluded.os, description=excluded.description""",
                (job_id, name.strip(), digest, tenant, environment, pool, binding, os_name, desc.strip(), int(now)),
            )
            control.event(db, now, "job_registered")
            row = db.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            return safe_job_row(row)

    def delete_job(self, job_id):
        jid = control.identifier(job_id)
        with self.ledger.transaction() as (db, now):
            control.check(db.execute("DELETE FROM jobs WHERE job_id=?", (jid,)).rowcount, "not_found", 404)
            control.event(db, now, "job_deleted")
            return {"job_id": jid, "deleted": True}

    def list_agents(self):
        with self._open_readonly_or_tick() as (db, now):
            control.tick(db, now, self.ledger.attempts)
            pool_policies = {
                (r["tenant"], r["environment"], r["pool"]): r["online_window_seconds"]
                for r in db.execute("SELECT tenant, environment, pool, online_window_seconds FROM pools")
            }
            agents = [
                safe_agent_row(
                    r,
                    now=now,
                    online_window=pool_policies.get((r["tenant"], r["environment"], r["pool"]), 30),
                )
                for r in db.execute("SELECT * FROM agents ORDER BY agent")
            ]
            done_by_agent = {
                r["owner"]: r["n"]
                for r in db.execute(
                    "SELECT owner, COUNT(*) AS n FROM runs WHERE state='done' AND owner IS NOT NULL GROUP BY owner"
                )
            }
            active = {
                r["owner"]: {
                    "run_id": r["run_id"],
                    "state": r["state"],
                    "attempt": r["attempt"],
                    "expires": r["expires"],
                }
                for r in db.execute(
                    "SELECT owner, run_id, state, attempt, expires FROM runs WHERE state IN ('running','committing')"
                )
            }
        for a in agents:
            a["active_run"] = active.get(a["agent"])
            a["done_count"] = done_by_agent.get(a["agent"], 0)
        return {"server_time": int(now), "agents": agents}

    def set_agent_weight(self, agent_id, body):
        control.check(isinstance(body, dict))
        agent = control.identifier(agent_id)
        weight = control.number(body.get("weight"), 1, 100)
        with self.ledger.transaction() as (db, now):
            control.check(
                db.execute("UPDATE agents SET weight=? WHERE agent=?", (weight, agent)).rowcount,
                "unknown_agent",
                404,
            )
            control.event(db, now, "weight_updated", agent=agent)
            return {"agent": agent, "weight": weight}

    def set_agent_draining(self, agent_id, draining):
        agent = control.identifier(agent_id)
        with self.ledger.transaction() as (db, now):
            control.check(
                db.execute("UPDATE agents SET draining=? WHERE agent=?", (int(draining), agent)).rowcount,
                "unknown_agent",
                404,
            )
            control.event(db, now, "drain" if draining else "undrain", agent=agent)
            return {"agent": agent, "draining": draining}

    def set_pool_policy(self, body):
        control.check(isinstance(body, dict))
        tenant = control.identifier(body.get("tenant", "demo"))
        environment = control.identifier(body.get("environment", "qa"))
        pool = control.identifier(body.get("pool", "default"))
        strategy = body.get("strategy", "least_loaded")
        control.check(strategy in control.LB_STRATEGIES, "invalid_strategy")
        grace = control.number(body.get("grace_seconds", 5), 0, 300)
        online_win = control.number(body.get("online_window_seconds", 30), 5, 600)
        reset_counters = bool(body.get("reset_counters", False))
        with self.ledger.transaction() as (db, now):
            db.execute(
                """INSERT INTO pools(tenant,environment,pool,strategy,grace_seconds,online_window_seconds)
                   VALUES(?,?,?,?,?,?) ON CONFLICT(tenant,environment,pool) DO UPDATE SET
                   strategy=excluded.strategy, grace_seconds=excluded.grace_seconds,
                   online_window_seconds=excluded.online_window_seconds""",
                (tenant, environment, pool, strategy, grace, online_win),
            )
            if reset_counters:
                db.execute(
                    """UPDATE agents SET dispatched_count=0, last_dispatched_seq=0
                       WHERE tenant=? AND environment=? AND pool=?""",
                    (tenant, environment, pool),
                )
            control.event(db, now, "pool_policy")
            return {
                "tenant": tenant,
                "environment": environment,
                "pool": pool,
                "strategy": strategy,
                "grace_seconds": grace,
                "online_window_seconds": online_win,
            }

    def allow_agent(self, body):
        control.check(isinstance(body, dict))
        agent = control.identifier(body.get("agent"))
        tenant = control.identifier(body.get("tenant", "demo"))
        environment = control.identifier(body.get("environment", "qa"))
        pool = control.identifier(body.get("pool", "default"))
        volume = body.get("volume")
        if volume == "":
            volume = None
        if volume is not None:
            control.check(control.matches(control.VOLUME, volume), "invalid_volume")
        auth = body.get("auth", "cert")
        control.check(auth in ("cert", "token"), "invalid_auth")
        if auth == "cert":
            credential = parse_pem_cert(body.get("client_cert_pem"))
        else:
            control.check(self.allow_dev_tokens, "dev_tokens_disabled", 403)
            raw_token = body.get("token")
            control.check(isinstance(raw_token, str) and control.matches(control.TOKEN, raw_token), "invalid_token")
            credential = raw_token.encode("ascii")
        result = self.ledger.allow(agent, (tenant, environment, pool), auth, credential, volume)
        return result

    def revoke_agent(self, agent_id):
        agent = control.identifier(agent_id)
        with self.ledger.transaction() as (db, now):
            control.check(
                db.execute("UPDATE agents SET enabled=0 WHERE agent=?", (agent,)).rowcount,
                "unknown_agent",
                404,
            )
            control.event(db, now, "revoked", agent=agent)
            return {"agent": agent, "enabled": False}

    def list_runs(self, *, state=None, os_name=None, pool=None, limit=200):
        limit = control.number(limit, 1, 1000)
        clauses = []
        params = []
        if state:
            control.check(state in ("queued", "running", "committing", "done", "failed", "cancelled"))
            clauses.append("state=?")
            params.append(state)
        if os_name:
            control.check(os_name in ("any", *control.OS_NAMES))
            clauses.append("os=?")
            params.append(os_name)
        if pool:
            clauses.append("pool=?")
            params.append(control.identifier(pool))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._open_readonly_or_tick() as (db, now):
            control.tick(db, now, self.ledger.attempts)
            rows = db.execute(
                f"SELECT * FROM runs{where} ORDER BY due DESC, rowid DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
            return {"server_time": int(now), "runs": [safe_run_row(r) for r in rows]}

    def get_run(self, run_id):
        run_id = control.identifier(run_id)
        with self._open_readonly_or_tick() as (db, now):
            control.tick(db, now, self.ledger.attempts)
            row = control.get_run(db, run_id)
            events = [dict(r) for r in db.execute(
                "SELECT * FROM events WHERE run_id=? ORDER BY seq DESC LIMIT 100",
                (run_id,),
            )]
            return {"server_time": int(now), "run": safe_run_row(row), "events": events}

    def enqueue_run(self, body):
        control.check(isinstance(body, dict))
        run_id = control.identifier(body.get("run_id"))
        control.check(not run_id.startswith("sched_"), "reserved_run_id")
        job_id = body.get("job_id")
        with self.ledger.transaction() as (db, now):
            if job_id:
                jid = control.identifier(job_id)
                job = db.execute("SELECT * FROM jobs WHERE job_id=?", (jid,)).fetchone()
                control.check(job, "unknown_job", 404)
                digest = body.get("digest") or job["digest"]
                tenant = body.get("tenant") or job["tenant"]
                environment = body.get("environment") or job["environment"]
                pool = body.get("pool") or job["pool"]
                binding = body.get("binding") or job["binding"]
                os_name = body.get("os") or job["os"]
            else:
                digest = body.get("digest")
                tenant = body.get("tenant", "demo")
                environment = body.get("environment", "qa")
                pool = body.get("pool", "default")
                binding = body.get("binding", "v1")
                os_name = body.get("os", "any")
            control.check(control.matches(control.DIGEST, digest), "invalid_digest")
            spec = {
                "tenant": control.identifier(tenant),
                "environment": control.identifier(environment),
                "pool": control.identifier(pool),
                "binding": control.identifier(binding),
                "digest": digest,
                "os": os_name,
            }
            control.check(spec["os"] in ("any", *control.OS_NAMES), "invalid_os")
            due = body.get("due")
            if due in ("", None):
                due = None
            else:
                due = control.number(due, 0, control.MAX_TIME)
            runtime = body.get("runtime")
            if runtime in ("", None):
                runtime = None
            else:
                control.check(runtime in control.RUNTIMES, "invalid_runtime")
            row = control.enqueue(db, now, run_id, spec, due, runtime=runtime)
            return safe_run_row(row)

    def cancel_run(self, run_id):
        run_id = control.identifier(run_id)
        with self.ledger.transaction() as (db, now):
            old = control.get_run(db, run_id)
            if old["state"] in ("queued", "running"):
                db.execute(
                    "UPDATE runs SET state='cancelled', expires=NULL, code=NULL, error_message=NULL WHERE run_id=?",
                    (run_id,),
                )
                control.event(db, now, "cancelled", run=old)
            return safe_run_row(control.get_run(db, run_id))

    def list_schedules(self):
        with self._open_readonly_or_tick() as (db, now):
            control.tick(db, now, self.ledger.attempts)
            rows = db.execute("SELECT * FROM schedules ORDER BY schedule_id").fetchall()
            return {"server_time": int(now), "schedules": [safe_schedule_row(r) for r in rows]}

    def create_schedule(self, body):
        control.check(isinstance(body, dict))
        schedule_id = control.identifier(body.get("schedule_id"))
        digest = body.get("digest")
        control.check(control.matches(control.DIGEST, digest), "invalid_digest")
        spec = {
            "tenant": control.identifier(body.get("tenant", "demo")),
            "environment": control.identifier(body.get("environment", "qa")),
            "pool": control.identifier(body.get("pool", "default")),
            "binding": control.identifier(body.get("binding", "v1")),
            "digest": digest,
            "os": body.get("os", "any"),
        }
        control.check(spec["os"] in ("any", *control.OS_NAMES), "invalid_os")
        interval = control.number(body.get("every_seconds"), 1, control.MAX_TIME)
        due = body.get("due")
        if due in ("", None):
            due = None
        else:
            due = control.number(due, 0, control.MAX_TIME)
        with self.ledger.transaction() as (db, now):
            control.catalog_entry(db, spec, now)
            old = db.execute(
                "SELECT * FROM schedules WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            if old:
                control.check(
                    all(old[k] == v for k, v in spec.items())
                    and old["every_seconds"] == interval
                    and (due is None or old["first_due"] == due),
                    "schedule_conflict",
                    409,
                )
                return safe_schedule_row(old)
            due_ts = int(now) if due is None else due
            db.execute(
                """INSERT INTO schedules(schedule_id,tenant,environment,pool,digest,
                   binding,os,first_due,next_due,every_seconds,enabled)
                   VALUES(?,?,?,?,?,?,?,?,?,?,1)""",
                (
                    schedule_id,
                    spec["tenant"],
                    spec["environment"],
                    spec["pool"],
                    spec["digest"],
                    spec["binding"],
                    spec["os"],
                    due_ts,
                    due_ts,
                    interval,
                ),
            )
            control.event(db, now, "scheduled", schedule=schedule_id)
            row = db.execute(
                "SELECT * FROM schedules WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            return safe_schedule_row(row)

    def set_schedule_enabled(self, schedule_id, enabled):
        sid = control.identifier(schedule_id)
        with self.ledger.transaction() as (db, now):
            control.check(
                db.execute(
                    "UPDATE schedules SET enabled=? WHERE schedule_id=?",
                    (int(enabled), sid),
                ).rowcount,
                "unknown_schedule",
                404,
            )
            control.event(db, now, "resume" if enabled else "pause", schedule=sid)
            return {"schedule_id": sid, "enabled": enabled}

    def list_events(self, *, action=None, run_id=None, agent=None, limit=200):
        limit = control.number(limit, 1, 2000)
        clauses = []
        params = []
        if action:
            control.check(isinstance(action, str) and len(action) <= 40)
            clauses.append("action=?")
            params.append(action)
        if run_id:
            clauses.append("run_id=?")
            params.append(control.identifier(run_id))
        if agent:
            clauses.append("agent=?")
            params.append(control.identifier(agent))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._open_readonly_or_tick() as (db, now):
            rows = db.execute(
                f"SELECT * FROM events{where} ORDER BY seq DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
            return {"server_time": int(now), "events": [dict(r) for r in rows]}

    # ------------------------------------------------------------------
    # Users, roles, auth tokens & Studio configuration sync
    # ------------------------------------------------------------------

    def _principal_from_row(self, row):
        return {
            "kind": "user",
            "username": row["username"],
            "display_name": row["display_name"] or row["username"],
            "email": row["email"],
            "role_id": row["role_id"],
            "role_name": row["role_name"],
            "permissions": control.parse_permissions(row["role_perms"]),
            "tenant": row["tenant"],
            "environment": row["environment"],
            "pool": row["pool"],
            "binding": row["binding"],
        }

    def resolve_principal(self, principal_key):
        if principal_key == "operator":
            return {**OPERATOR_PRINCIPAL, "permissions": list(OPERATOR_PRINCIPAL["permissions"])}
        if not isinstance(principal_key, str) or not principal_key.startswith("user:"):
            return None
        username = principal_key[5:]
        if not control.matches(control.ID, username):
            return None
        with self.ledger.transaction(operation="inspect") as (db, _):
            row = db.execute(
                """SELECT u.*, r.name AS role_name, r.permissions_json AS role_perms
                   FROM users u JOIN roles r ON r.role_id=u.role_id
                   WHERE u.username=? AND u.enabled=1""",
                (username,),
            ).fetchone()
            return self._principal_from_row(row) if row else None

    def authenticate_user_token(self, raw_token):
        if not isinstance(raw_token, str) or not raw_token.startswith("pcu_"):
            return None
        if not control.matches(control.TOKEN, raw_token):
            return None
        token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        with self.ledger.transaction() as (db, now):
            row = db.execute(
                """SELECT t.token_hash, t.expires_at, t.revoked,
                          u.username, u.display_name, u.email, u.role_id, u.enabled,
                          u.tenant, u.environment, u.pool, u.binding,
                          r.name AS role_name, r.permissions_json AS role_perms
                   FROM user_tokens t
                   JOIN users u ON u.username=t.username
                   JOIN roles r ON r.role_id=u.role_id
                   WHERE t.token_hash=?""",
                (token_hash,),
            ).fetchone()
            if not row or row["revoked"] or not row["enabled"] or row["expires_at"] <= now:
                return None
            db.execute("UPDATE user_tokens SET last_used_at=? WHERE token_hash=?", (int(now), token_hash))
            return self._principal_from_row(row)

    def login_user(self, username, password, *, issue_token=False, label="studio"):
        control.check(isinstance(username, str) and isinstance(password, str), "invalid_credentials", 401)
        uname = username.strip()
        if not control.matches(control.ID, uname) or uname == "operator":
            raise control.Error(401, "invalid_credentials")
        safe_label = (label or "studio").strip()[:40] if isinstance(label, str) else "studio"
        with self.ledger.transaction() as (db, now):
            row = db.execute(
                """SELECT u.*, r.name AS role_name, r.permissions_json AS role_perms
                   FROM users u JOIN roles r ON r.role_id=u.role_id
                   WHERE u.username=?""",
                (uname,),
            ).fetchone()
        # Keep password verification outside the shared scheduler writer lock.
        if not row or not row["enabled"] or not control.verify_password(password, row["password_hash"]):
            raise control.Error(401, "invalid_credentials")
        with self.ledger.transaction() as (db, now):
            row = db.execute(
                """SELECT u.*, r.name AS role_name, r.permissions_json AS role_perms
                   FROM users u JOIN roles r ON r.role_id=u.role_id
                   WHERE u.username=? AND u.enabled=1 AND u.password_hash=?""",
                (uname, row["password_hash"]),
            ).fetchone()
            control.check(row, "invalid_credentials", 401)
            db.execute("UPDATE users SET last_login=? WHERE username=?", (int(now), uname))
            raw_token = None
            expires_at = None
            if issue_token:
                db.execute("DELETE FROM user_tokens WHERE username=? AND (revoked=1 OR expires_at<=?)",
                           (uname, int(now)))
                raw_token = "pcu_" + secrets.token_hex(32)
                token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
                expires_at = int(now) + control.USER_TOKEN_TTL_SECONDS
                db.execute(
                    """INSERT INTO user_tokens(token_hash,username,label,created_at,expires_at,last_used_at,revoked)
                       VALUES(?,?,?,?,?,?,0)""",
                    (token_hash, uname, safe_label, int(now), expires_at, int(now)),
                )
            control.event(db, now, "user_login")
            return self._principal_from_row(row), raw_token, expires_at

    def revoke_user_token(self, raw_token):
        if not isinstance(raw_token, str) or not raw_token.startswith("pcu_"):
            return
        token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        with self.ledger.transaction() as (db, _):
            db.execute("UPDATE user_tokens SET revoked=1 WHERE token_hash=?", (token_hash,))

    def list_roles(self):
        with self._open_readonly_or_tick() as (db, now):
            counts = {r["role_id"]: r["n"] for r in db.execute(
                "SELECT role_id, COUNT(*) AS n FROM users GROUP BY role_id"
            )}
            rows = db.execute("SELECT * FROM roles ORDER BY is_system DESC, role_id").fetchall()
            return {
                "server_time": int(now),
                "permissions": list(control.ROLE_PERMISSIONS),
                "roles": [control.safe_role_row(r, counts.get(r["role_id"], 0)) for r in rows],
            }

    def save_role(self, body):
        control.check(isinstance(body, dict))
        role_id = control.identifier(body.get("role_id"))
        name = body.get("name", "")
        control.check(isinstance(name, str) and 1 <= len(name.strip()) <= 80, "invalid_name")
        desc = body.get("description", "")
        control.check(isinstance(desc, str) and len(desc.strip()) <= 300, "invalid_description")
        perms = control.normalize_permissions(body.get("permissions", []))
        with self.ledger.transaction() as (db, now):
            old = db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone()
            if old:
                control.check(not old["is_system"], "system_role_immutable", 409)
                db.execute(
                    """UPDATE roles SET name=?, description=?, permissions_json=?, updated_at=?
                       WHERE role_id=?""",
                    (name.strip(), desc.strip(), json.dumps(perms, separators=(",", ":")), int(now), role_id),
                )
                control.event(db, now, "role_updated")
            else:
                db.execute(
                    """INSERT INTO roles(role_id,name,description,permissions_json,is_system,created_at,updated_at)
                       VALUES(?,?,?,?,0,?,?)""",
                    (role_id, name.strip(), desc.strip(), json.dumps(perms, separators=(",", ":")), int(now), int(now)),
                )
                control.event(db, now, "role_created")
            count = db.execute("SELECT COUNT(*) AS n FROM users WHERE role_id=?", (role_id,)).fetchone()["n"]
            row = db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone()
            return control.safe_role_row(row, count)

    def delete_role(self, role_id):
        rid = control.identifier(role_id)
        with self.ledger.transaction() as (db, now):
            old = db.execute("SELECT * FROM roles WHERE role_id=?", (rid,)).fetchone()
            control.check(old is not None, "not_found", 404)
            control.check(not old["is_system"], "system_role_immutable", 409)
            in_use = db.execute("SELECT COUNT(*) AS n FROM users WHERE role_id=?", (rid,)).fetchone()["n"]
            control.check(in_use == 0, "role_in_use", 409)
            db.execute("DELETE FROM roles WHERE role_id=?", (rid,))
            control.event(db, now, "role_deleted")
            return {"role_id": rid, "deleted": True}

    def list_users(self):
        with self._open_readonly_or_tick() as (db, now):
            counts = {r["role_id"]: r["n"] for r in db.execute(
                "SELECT role_id, COUNT(*) AS n FROM users GROUP BY role_id"
            )}
            roles = [
                control.safe_role_row(r, counts.get(r["role_id"], 0))
                for r in db.execute("SELECT * FROM roles ORDER BY is_system DESC, role_id")
            ]
            rows = db.execute(
                """SELECT u.*, r.name AS role_name, r.permissions_json AS role_perms
                   FROM users u JOIN roles r ON r.role_id=u.role_id
                   ORDER BY u.username"""
            ).fetchall()
            users = [
                control.safe_user_row(r, role_name=r["role_name"], permissions=control.parse_permissions(r["role_perms"]))
                for r in rows
            ]
            return {
                "server_time": int(now),
                "password_min_length": control.password_min_length(),
                "permissions": list(control.ROLE_PERMISSIONS),
                "users": users,
                "roles": roles,
            }

    def create_user(self, body):
        control.check(isinstance(body, dict))
        username = control.identifier(body.get("username"))
        control.check(username != "operator", "reserved_username")
        display = body.get("display_name", "")
        control.check(isinstance(display, str) and len(display.strip()) <= 120, "invalid_name")
        email = body.get("email", "")
        control.check(isinstance(email, str) and len(email.strip()) <= 160
                      and "\r" not in email and "\n" not in email, "invalid_email")
        role_id = control.identifier(body.get("role_id"))
        pw_hash = control.hash_password(body.get("password"))
        enabled = body.get("enabled", True)
        control.check(type(enabled) is bool, "invalid_request")
        tenant = control.identifier(body.get("tenant", "demo"))
        environment = control.identifier(body.get("environment", "qa"))
        pool = control.identifier(body.get("pool", "default"))
        binding = control.identifier(body.get("binding", "v1"))
        with self.ledger.transaction() as (db, now):
            role = db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone()
            control.check(role is not None, "unknown_role")
            control.check(
                db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone() is None,
                "user_exists",
                409,
            )
            db.execute(
                """INSERT INTO users(username,display_name,email,role_id,password_hash,enabled,
                   tenant,environment,pool,binding,created_at,updated_at,last_login)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)""",
                (username, display.strip(), email.strip(), role_id, pw_hash, int(enabled),
                 tenant, environment, pool, binding, int(now), int(now)),
            )
            control.event(db, now, "user_created")
            row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            return control.safe_user_row(
                row, role_name=role["name"], permissions=control.parse_permissions(role["permissions_json"])
            )

    def update_user(self, username, body, *, actor_username=None):
        control.check(isinstance(body, dict))
        uname = control.identifier(username)
        with self.ledger.transaction() as (db, now):
            old = db.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
            control.check(old is not None, "not_found", 404)
            display = old["display_name"]
            if "display_name" in body:
                control.check(isinstance(body["display_name"], str) and len(body["display_name"].strip()) <= 120,
                              "invalid_name")
                display = body["display_name"].strip()
            email = old["email"]
            if "email" in body:
                control.check(isinstance(body["email"], str) and len(body["email"].strip()) <= 160
                              and "\r" not in body["email"] and "\n" not in body["email"], "invalid_email")
                email = body["email"].strip()
            role_id = control.identifier(body["role_id"]) if "role_id" in body else old["role_id"]
            role = db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone()
            control.check(role is not None, "unknown_role")
            new_perms = control.parse_permissions(role["permissions_json"])
            enabled = bool(old["enabled"])
            if "enabled" in body:
                control.check(type(body["enabled"]) is bool, "invalid_request")
                enabled = body["enabled"]
            if actor_username == uname:
                control.check(enabled and "users:manage" in new_perms, "cannot_modify_self", 409)
            tenant = control.identifier(body["tenant"]) if "tenant" in body else old["tenant"]
            environment = control.identifier(body["environment"]) if "environment" in body else old["environment"]
            pool = control.identifier(body["pool"]) if "pool" in body else old["pool"]
            binding = control.identifier(body["binding"]) if "binding" in body else old["binding"]
            db.execute(
                """UPDATE users SET display_name=?, email=?, role_id=?, enabled=?,
                   tenant=?, environment=?, pool=?, binding=?, updated_at=?
                   WHERE username=?""",
                (display, email, role_id, int(enabled), tenant, environment, pool, binding, int(now), uname),
            )
            should_revoke = not enabled
            if not enabled:
                db.execute("UPDATE user_tokens SET revoked=1 WHERE username=?", (uname,))
            control.event(db, now, "user_updated")
            row = db.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
            return control.safe_user_row(row, role_name=role["name"], permissions=new_perms), should_revoke

    def set_user_password(self, username, body):
        control.check(isinstance(body, dict))
        uname = control.identifier(username)
        pw_hash = control.hash_password(body.get("password"))
        with self.ledger.transaction() as (db, now):
            control.check(
                db.execute("UPDATE users SET password_hash=?, updated_at=? WHERE username=?",
                           (pw_hash, int(now), uname)).rowcount,
                "not_found",
                404,
            )
            db.execute("UPDATE user_tokens SET revoked=1 WHERE username=?", (uname,))
            control.event(db, now, "user_updated")
            return {"username": uname, "updated": True}

    def delete_user(self, username, *, actor_username=None):
        uname = control.identifier(username)
        control.check(actor_username != uname, "cannot_modify_self", 409)
        with self.ledger.transaction() as (db, now):
            control.check(
                db.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone() is not None,
                "not_found",
                404,
            )
            db.execute("DELETE FROM studio_configs WHERE scope_key=?", (f"user:{uname}",))
            db.execute("DELETE FROM users WHERE username=?", (uname,))
            control.event(db, now, "user_deleted")
            return {"username": uname, "deleted": True}

    def _read_config_layer(self, db, scope_key):
        row = db.execute("SELECT * FROM studio_configs WHERE scope_key=?", (scope_key,)).fetchone()
        if not row:
            return {"version": 0, "updated_by": "", "updated_at": 0, "config": {}}
        try:
            cfg = json.loads(row["config_json"] or "{}")
            if not isinstance(cfg, dict):
                cfg = {}
        except ValueError:
            cfg = {}
        if self.ledger.private_mode:
            # Also protect older rows written before private sync was restricted.
            cfg = {k: v for k, v in cfg.items() if k in ("publish_defaults", "preferences")}
            if isinstance(cfg.get("publish_defaults"), dict):
                cfg["publish_defaults"].update(pair_local_keys=False, sync_local_db_bindings=False,
                                               bundle_db_connections=False)
        return {
            "version": int(row["version"]),
            "updated_by": row["updated_by"],
            "updated_at": int(row["updated_at"]),
            "config": cfg,
        }

    def _merge_studio_configs(self, principal, shared_cfg, personal_cfg):
        publish_defaults = {
            "tenant": principal["tenant"],
            "environment": principal["environment"],
            "pool": principal["pool"],
            "binding": principal["binding"],
            "os": "any",
            "ttl_days": 30,
            "enqueue_now": False,
            "pair_local_keys": not self.ledger.private_mode,
            "sync_local_db_bindings": False,
            "bundle_db_connections": False,
        }
        contexts = {}
        connections_by_name = {}
        preferences = {}
        for layer in (shared_cfg, personal_cfg):
            if not isinstance(layer, dict):
                continue
            if isinstance(layer.get("publish_defaults"), dict):
                publish_defaults.update(layer["publish_defaults"])
            if isinstance(layer.get("contexts"), dict):
                contexts.update(layer["contexts"])
            if isinstance(layer.get("connections"), list):
                for conn in layer["connections"]:
                    if isinstance(conn, dict) and isinstance(conn.get("name"), str):
                        connections_by_name[conn["name"]] = conn
            if isinstance(layer.get("preferences"), dict):
                preferences.update(layer["preferences"])
        return {
            "publish_defaults": publish_defaults,
            "contexts": contexts,
            "connections": [connections_by_name[k] for k in sorted(connections_by_name.keys(), key=str.lower)],
            "preferences": preferences,
        }

    def get_studio_config(self, principal):
        perms = principal.get("permissions", [])
        with self._open_readonly_or_tick() as (db, now):
            shared = self._read_config_layer(db, "shared")
            personal = self._read_config_layer(db, f"user:{principal['username']}")
        effective = self._merge_studio_configs(principal, shared["config"], personal["config"])
        return {
            "private_registry": self.ledger.private_mode,
            "server_time": int(now),
            "user": principal,
            "shared": shared,
            "personal": personal,
            "effective": effective,
            "can_write_shared": "studio:sync_write" in perms,
            "can_write_personal": "studio:sync_write" in perms,
        }

    def save_studio_config(self, principal, body):
        control.check(isinstance(body, dict))
        scope = body.get("scope", "personal")
        control.check(scope in ("shared", "personal"), "invalid_scope")
        normalized = control.validate_studio_config(body.get("config", {}))
        if self.ledger.private_mode:
            defaults = normalized.get("publish_defaults", {})
            control.check(not (normalized.get("contexts") or normalized.get("connections")
                               or defaults.get("sync_local_db_bindings") or defaults.get("bundle_db_connections")),
                          "private_bindings_required", 403)
            normalized.pop("contexts", None)
            normalized.pop("connections", None)
            if defaults:
                defaults["pair_local_keys"] = False
        base_version = body.get("base_version")
        if base_version is not None:
            base_version = control.number(base_version, 0, 1_000_000_000)
        scope_key = "shared" if scope == "shared" else f"user:{principal['username']}"
        encoded = json.dumps(normalized, separators=(",", ":"), ensure_ascii=False)
        with self.ledger.transaction() as (db, now):
            old = db.execute("SELECT version FROM studio_configs WHERE scope_key=?", (scope_key,)).fetchone()
            cur_version = int(old["version"]) if old else 0
            if base_version is not None and base_version != cur_version:
                raise control.Error(409, "config_version_conflict")
            new_version = cur_version + 1
            db.execute(
                """INSERT INTO studio_configs(scope_key,version,config_json,updated_by,updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(scope_key) DO UPDATE SET
                   version=excluded.version, config_json=excluded.config_json,
                   updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
                (scope_key, new_version, encoded, principal["username"], int(now)),
            )
            control.event(db, now, "studio_config_updated")
        return self.get_studio_config(principal)

    # ------------------------------------------------------------------
    # Admin-configurable database logging ("log everything to database")
    # ------------------------------------------------------------------

    def _same_password_scope(self, a, b):
        return (
            a.get("backend") == b.get("backend")
            and (a.get("host") or "") == (b.get("host") or "")
            and int(a.get("port") or 0) == int(b.get("port") or 0)
            and (a.get("username") or "") == (b.get("username") or "")
        )

    def _extract_raw_log_config(self, body):
        control.check(isinstance(body, dict), "invalid_log_config")
        if "config" in body:
            raw = body.get("config")
            control.check(isinstance(raw, dict), "invalid_log_config")
            raw = dict(raw)
            for key in ("password", "clear_password"):
                if key in body and key not in raw:
                    raw[key] = body[key]
            return raw
        return dict(body)

    def get_logging_config(self):
        cfg, stored_pw, meta = self.ledger.log_sink.get_config_state(force_refresh=True)
        pub = log_store.public_log_config(
            cfg,
            has_password=bool(stored_pw),
            ledger_path=self.ledger.path,
            private_mode=self.ledger.private_mode,
        )
        return {
            "server_time": int(time.time()),
            "version": meta["version"],
            "updated_by": meta["updated_by"],
            "updated_at": meta["updated_at"],
            "default_is_sqlite": not self.ledger.private_mode,
            "private_registry": self.ledger.private_mode,
            "config": pub,
            "status": self.ledger.log_sink.status(),
        }

    def test_logging_config(self, body):
        raw = self._extract_raw_log_config(body)
        try:
            cfg, pw_action = log_store.validate_log_config(raw, private_mode=self.ledger.private_mode)
        except ValueError:
            raise control.Error(400, "invalid_log_config") from None
        current_cfg, stored_pw, _ = self.ledger.log_sink.get_config_state(force_refresh=True)
        if pw_action[0] == "set":
            candidate_pw = pw_action[1]
        elif pw_action[0] == "clear":
            candidate_pw = ""
        elif cfg.get("password_env"):
            candidate_pw = os.environ.get(cfg["password_env"], "")
        elif self._same_password_scope(cfg, current_cfg):
            candidate_pw = stored_pw
        else:
            candidate_pw = ""
        result = log_store.test_connection(
            cfg,
            candidate_pw,
            ledger_path=self.ledger.path,
            private_mode=self.ledger.private_mode,
            create_table=False,
        )
        self.ledger.log_sink.record(
            level="info" if result.get("ok") else "warn",
            category="logging",
            action="log_config_tested",
            resource=result.get("target_label"),
            error_code=None if result.get("ok") else result.get("error"),
            message="Tested log database connection" if result.get("ok") else f"Log DB test failed: {result.get('error')}",
            details={"backend": cfg["backend"], "ok": bool(result.get("ok")), "latency_ms": result.get("latency_ms")},
        )
        return result

    def save_logging_config(self, principal, body):
        control.check(isinstance(body, dict), "invalid_log_config")
        raw = self._extract_raw_log_config(body)
        try:
            cfg, pw_action = log_store.validate_log_config(raw, private_mode=self.ledger.private_mode)
        except ValueError:
            raise control.Error(400, "invalid_log_config") from None
        base_version = body.get("base_version")
        if base_version is not None:
            base_version = control.number(base_version, 0, 1_000_000_000)
        test_before_save = body.get("test_before_save", True)
        control.check(type(test_before_save) is bool, "invalid_log_config")
        migrate_existing = body.get("migrate_existing", False)
        control.check(type(migrate_existing) is bool, "invalid_log_config")

        current_cfg, stored_pw, _ = self.ledger.log_sink.get_config_state(force_refresh=True)
        same_scope = self._same_password_scope(cfg, current_cfg)
        if pw_action[0] == "set":
            effective_pw = pw_action[1]
            secret_op = ("set", effective_pw)
        elif pw_action[0] == "clear":
            effective_pw = ""
            secret_op = ("clear", None)
        elif cfg.get("password_env"):
            effective_pw = os.environ.get(cfg["password_env"], "")
            secret_op = ("keep", None) if same_scope else ("clear", None)
        elif same_scope:
            effective_pw = stored_pw
            secret_op = ("keep", None)
        else:
            effective_pw = ""
            secret_op = ("clear", None)

        if cfg["backend"] != "sqlite" and cfg["enabled"] and test_before_save:
            res = log_store.test_connection(
                cfg,
                effective_pw,
                ledger_path=self.ledger.path,
                private_mode=self.ledger.private_mode,
                create_table=bool(cfg.get("auto_create_table", True)),
            )
            if not res.get("ok"):
                return 400, {
                    "ok": False,
                    "error": res.get("error", "log_db_connection_failed"),
                    "detail": res.get("detail", "Could not connect to the log database."),
                }
        elif cfg["backend"] == "sqlite" and cfg.get("sqlite_path") and cfg["enabled"] and test_before_save:
            res = log_store.test_connection(
                cfg,
                "",
                ledger_path=self.ledger.path,
                private_mode=self.ledger.private_mode,
                create_table=bool(cfg.get("auto_create_table", True)),
            )
            if not res.get("ok"):
                return 400, {
                    "ok": False,
                    "error": res.get("error", "sqlite_path_unavailable"),
                    "detail": res.get("detail", "Could not open the configured SQLite file."),
                }

        encoded = json.dumps(cfg, separators=(",", ":"), ensure_ascii=False)
        target_desc = log_store.target_label(
            cfg, ledger_path=self.ledger.path, private_mode=self.ledger.private_mode
        )
        with self.ledger.transaction() as (db, now):
            old = db.execute(
                "SELECT version FROM system_settings WHERE setting_key=?", (log_store.SETTING_KEY,)
            ).fetchone()
            cur_version = int(old["version"]) if old else 0
            if base_version is not None and base_version != cur_version:
                raise control.Error(409, "config_version_conflict")
            new_version = cur_version + 1
            db.execute(
                """INSERT INTO system_settings(setting_key,version,value_json,updated_by,updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(setting_key) DO UPDATE SET
                   version=excluded.version, value_json=excluded.value_json,
                   updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
                (log_store.SETTING_KEY, new_version, encoded, principal["username"], int(now)),
            )
            if secret_op[0] == "set":
                db.execute(
                    """INSERT INTO system_secrets(secret_key,secret_value,updated_by,updated_at)
                       VALUES(?,?,?,?)
                       ON CONFLICT(secret_key) DO UPDATE SET
                       secret_value=excluded.secret_value, updated_by=excluded.updated_by,
                       updated_at=excluded.updated_at""",
                    (log_store.SECRET_KEY, secret_op[1], principal["username"], int(now)),
                )
            elif secret_op[0] == "clear":
                db.execute("DELETE FROM system_secrets WHERE secret_key=?", (log_store.SECRET_KEY,))
            control.event(
                db,
                now,
                "log_config_updated",
                resource=target_desc,
                message=f"Updated database logging to {target_desc}",
                details={
                    "backend": cfg["backend"],
                    "enabled": cfg["enabled"],
                    "log_everything": cfg["log_everything"],
                    "version": new_version,
                },
            )

        self.ledger.log_sink.invalidate_cache()
        migration = None
        migration_error = None
        if migrate_existing and not log_store.uses_builtin_ledger(cfg, private_mode=self.ledger.private_mode):
            try:
                migration = self.ledger.log_sink.migrate_local_logs(cfg, effective_pw)
                self.ledger.log_sink.record(
                    level="info",
                    category="logging",
                    action="log_db_migrated",
                    resource=target_desc,
                    message=f"Migrated {migration['migrated']} logs to {target_desc}",
                    details=migration,
                )
            except Exception as exc:
                migration_error = log_store.sanitize_text(
                    str(exc), secrets_to_scrub=(effective_pw,) if effective_pw else (), max_len=240
                ) or "log_db_unavailable"

        payload = self.get_logging_config()
        if migration is not None:
            payload["migration"] = migration
        if migration_error is not None:
            payload["migration_error"] = migration_error
        return 200, payload

    def migrate_logging_store(self, principal, body):
        cfg, stored_pw, _ = self.ledger.log_sink.get_config_state(force_refresh=True)
        control.check(
            not log_store.uses_builtin_ledger(cfg, private_mode=self.ledger.private_mode),
            "invalid_log_config",
        )
        password = log_store.resolve_effective_password(cfg, stored_pw)
        target_desc = log_store.target_label(
            cfg, ledger_path=self.ledger.path, private_mode=self.ledger.private_mode
        )
        try:
            res = self.ledger.log_sink.migrate_local_logs(cfg, password)
        except Exception as exc:
            detail = log_store.sanitize_text(
                str(exc), secrets_to_scrub=(password,) if password else (), max_len=300
            ) or "log_db_unavailable"
            return 400, {"ok": False, "error": "log_db_connection_failed", "detail": detail}
        with self.ledger.transaction() as (db, now):
            control.event(
                db,
                now,
                "log_db_migrated",
                resource=target_desc,
                message=f"Migrated {res['migrated']} logs to {target_desc}",
                details=res,
            )
        return 200, {"ok": True, **res}

    def purge_logs(self, principal, body):
        control.check(isinstance(body, dict), "invalid_request")
        days = body.get("retention_days")
        if days is not None:
            days = control.number(days, 1, 3650)
        try:
            res = self.ledger.log_sink.purge_logs(days)
        except ValueError:
            raise control.Error(400, "invalid_number") from None
        except Exception:
            raise control.Error(503, "log_db_unavailable") from None
        with self.ledger.transaction() as (db, now):
            control.event(
                db,
                now,
                "logs_purged",
                message=f"Purged {res['deleted']} logs older than {res['retention_days']} days",
                details=res,
            )
        return res

    def list_logs(
        self,
        *,
        level=None,
        source=None,
        category=None,
        action=None,
        actor=None,
        run_id=None,
        agent=None,
        search=None,
        store="active",
        limit=200,
        offset=0,
    ):
        limit = control.number(limit, 1, 1000)
        offset = control.number(offset, 0, 1_000_000)
        control.check(store in ("active", "local"), "invalid_request")
        if level:
            control.check(level in ("info", "warn", "error"), "invalid_request")
        if source:
            control.check(isinstance(source, str) and len(source) <= 32, "invalid_request")
        if category:
            control.check(isinstance(category, str) and len(category) <= 32, "invalid_request")
        if action:
            control.check(isinstance(action, str) and len(action) <= 64, "invalid_request")
        if actor:
            control.check(isinstance(actor, str) and len(actor) <= 128, "invalid_request")
        if run_id:
            control.check(isinstance(run_id, str) and len(run_id) <= 64, "invalid_request")
        if agent:
            control.check(isinstance(agent, str) and len(agent) <= 64, "invalid_request")
        if search:
            control.check(isinstance(search, str) and len(search) <= 128, "invalid_request")
        filters = {
            "level": level,
            "source": source,
            "category": category,
            "action": action,
            "actor": actor,
            "run_id": run_id,
            "agent": agent,
            "search": search,
            "limit": limit,
            "offset": offset,
        }
        try:
            return self.ledger.log_sink.query_logs(filters, store=store)
        except RuntimeError:
            raise control.Error(503, "log_db_unavailable") from None


class ConsoleHandler(BaseHTTPRequestHandler):
    """Hardened HTTP handler for Control Center static UI and JSON admin API."""

    def log_message(self, fmt, *args):
        pass

    def _security_headers(self, *, is_api=True):
        self.send_header("Connection", "close")
        if self.server.tls is not None and self.server.sessions.named_only:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        if is_api:
            self.send_header("Cache-Control", "no-store")
        else:
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")

    def _flush_audit_log(self):
        audit = getattr(self, "_audit_ctx", None)
        if audit is None or audit.get("flushed"):
            return
        audit["flushed"] = True
        try:
            status = int(audit["status"])
            duration_ms = int((time.monotonic() - audit["t0"]) * 1000)
            api_path = audit["api_path"]
            error_code = audit.get("error_code")
            client_ip = audit.get("client_ip")
            if api_path == "/api/auth/login" and status == 401:
                action = "login_failed"
                category = "auth"
                level = "warn"
                actor = audit.get("attempted_actor") or "anonymous"
                actor_role = None
                message = f"Sign-in failed for {actor}" if audit.get("attempted_actor") else "Sign-in failed"
                is_poll = False
            elif status in (401, 403) and audit.get("action") is None:
                action = "auth_denied"
                category = "auth"
                level = "warn"
                actor = audit.get("actor") or "anonymous"
                actor_role = audit.get("actor_role")
                message = f"Access denied: {self.command} {api_path}" + (f" ({error_code})" if error_code else "")
                is_poll = False
            else:
                action = audit.get("action") or "http_request"
                category = audit.get("category") or "api"
                level = "error" if status >= 500 else ("warn" if status >= 400 else "info")
                actor = audit.get("actor") or ("anonymous" if status >= 400 else None)
                actor_role = audit.get("actor_role")
                message = audit.get("message") or (
                    f"{self.command} {api_path} -> {status}" + (f" ({error_code})" if error_code else "")
                )
                is_poll = (
                    self.command == "GET"
                    and api_path in log_store.POLLING_CONSOLE_PATHS
                    and status < 400
                )
            now_f = time.time()
            try:
                control.emit_audit_event(
                    "console",
                    action,
                    at=now_f,
                    level=level,
                    actor=actor,
                    actor_role=actor_role,
                    status=status,
                    error_code=error_code,
                )
            except Exception:
                pass
            self.server.service.ledger.log_sink.write_batch_safe([log_store.normalize_entry({
                "at_f": now_f,
                "level": level,
                "source": "control_center",
                "category": category,
                "action": action,
                "actor": actor,
                "actor_role": actor_role,
                "method": self.command,
                "path": api_path,
                "status_code": status,
                "duration_ms": duration_ms,
                "client_ip": client_ip,
                "error_code": error_code,
                "message": message,
                "is_poll": is_poll,
            })])
        except Exception:
            pass

    def reply_json(self, status, obj, *, extra_headers=()):
        if self.server.sessions.named_only and self.path == "/api/auth/session":
            obj = {**obj, "named_accounts_only": True}
        if hasattr(self, "_audit_ctx") and self._audit_ctx is not None:
            self._audit_ctx["status"] = status
            self._flush_audit_log()
        self.close_connection = True
        data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response_only(status)
        self._security_headers(is_api=True)
        for name, value in extra_headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def reply_bytes(self, status, data, content_type):
        self.close_connection = True
        self.send_response_only(status)
        self._security_headers(is_api=False)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _cookie_sid(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _session_cookie_header(self, sid, *, clear=False):
        attrs = [
            f"{SESSION_COOKIE}={'deleted' if clear else sid}",
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
        ]
        if self.server.tls is not None:
            attrs.append("Secure")
        if clear:
            attrs.append("Max-Age=0")
        return ("Set-Cookie", "; ".join(attrs))

    def _body_length(self):
        control.check(len(self.headers.get_all("Content-Length", [])) <= 1
                      and self.headers.get("Transfer-Encoding") is None, "invalid_request")
        length = self.headers.get("Content-Length", "0")
        control.check(length.isascii() and length.isdigit() and len(length) <= 8, "invalid_request")
        size = int(length)
        control.check(size <= MAX_ADMIN_BODY, "too_large", 413)
        return size

    def _read_json(self):
        size = self._body_length()
        raw = self.rfile.read(size) if size else b"{}"
        control.check(len(raw) == size or size == 0, "invalid_request")
        if size > 0:
            ctype = self.headers.get("Content-Type", "").lower().split(";")[0].strip()
            control.check(ctype == "application/json", "expected_json", 415)
        try:
            obj = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=control.unique_object,
                parse_constant=control.reject_number,
                parse_float=control.reject_number,
            )
        except (ValueError, UnicodeDecodeError):
            raise control.Error(400, "invalid_json")
        control.check(isinstance(obj, dict), "invalid_json")
        return obj

    def _require_auth(self, *, require_csrf=False, permission=None):
        svc = self.server.service
        sid = self._cookie_sid()
        entry = self.server.sessions.get_session(sid)
        bearer_token = None
        if entry is None:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                candidate = auth[7:]
                if self.server.sessions.verify_admin_token(candidate):
                    principal = {**OPERATOR_PRINCIPAL, "permissions": list(OPERATOR_PRINCIPAL["permissions"])}
                    bearer_token = candidate
                else:
                    principal = svc.authenticate_user_token(candidate)
                    if principal is None:
                        raise control.Error(401, "unauthorized")
                    bearer_token = candidate
            else:
                raise control.Error(401, "unauthorized")
            sid = None
            csrf = None
        else:
            csrf, principal_key = entry
            principal = svc.resolve_principal(principal_key)
            if principal is None:
                self.server.sessions.revoke(sid)
                raise control.Error(401, "unauthorized")
            if require_csrf:
                sent = self.headers.get("X-PipeCraft-CSRF", "")
                control.check(sent.isascii() and hmac.compare_digest(csrf, sent), "csrf_required", 403)
        if permission is not None and permission not in principal["permissions"]:
            if hasattr(self, "_audit_ctx") and self._audit_ctx is not None:
                self._audit_ctx["actor"] = principal["username"]
                self._audit_ctx["actor_role"] = principal["role_id"]
                self._audit_ctx["act_ctx"]["actor"] = principal["username"]
                self._audit_ctx["act_ctx"]["actor_role"] = principal["role_id"]
            raise control.Error(403, "forbidden")
        if hasattr(self, "_audit_ctx") and self._audit_ctx is not None:
            self._audit_ctx["actor"] = principal["username"]
            self._audit_ctx["actor_role"] = principal["role_id"]
            self._audit_ctx["act_ctx"]["actor"] = principal["username"]
            self._audit_ctx["act_ctx"]["actor_role"] = principal["role_id"]
        return sid, csrf, principal, bearer_token

    def _handle_api(self, parsed):
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=False)
        svc = self.server.service

        if path == "/api/auth/session" and self.command == "GET":
            sid = self._cookie_sid()
            entry = self.server.sessions.get_session(sid)
            if entry is None:
                return self.reply_json(200, {
                    "authenticated": False,
                    "allow_dev_tokens": svc.allow_dev_tokens,
                    "password_min_length": control.password_min_length(),
                })
            csrf, principal_key = entry
            principal = svc.resolve_principal(principal_key)
            if principal is None:
                self.server.sessions.revoke(sid)
                return self.reply_json(200, {
                    "authenticated": False,
                    "allow_dev_tokens": svc.allow_dev_tokens,
                    "password_min_length": control.password_min_length(),
                })
            return self.reply_json(200, {
                "authenticated": True,
                "csrf_token": csrf,
                "allow_dev_tokens": svc.allow_dev_tokens,
                "password_min_length": control.password_min_length(),
                "user": principal,
            })

        if path == "/api/auth/me" and self.command == "GET":
            _, _, principal, _ = self._require_auth(require_csrf=False)
            return self.reply_json(200, {
                "authenticated": True,
                "allow_dev_tokens": svc.allow_dev_tokens,
                "password_min_length": control.password_min_length(),
                "user": principal,
            })

        if path == "/api/auth/login" and self.command == "POST":
            body = self._read_json()
            self.server.sessions.admit_login(self.client_address[0])
            wants_token = bool(body.get("client") == "studio" or body.get("issue_token"))
            audit = getattr(self, "_audit_ctx", None)
            if "username" in body or "password" in body:
                attempted_user = body.get("username", "")
                if audit is not None and isinstance(attempted_user, str) and control.matches(control.ID, attempted_user.strip()):
                    audit["attempted_actor"] = attempted_user.strip()
                label = "studio" if body.get("client") == "studio" else "web"
                principal, access_token, expires_at = svc.login_user(
                    body.get("username", ""),
                    body.get("password", ""),
                    issue_token=wants_token,
                    label=label,
                )
                if audit is not None:
                    audit["actor"] = principal["username"]
                    audit["actor_role"] = principal["role_id"]
                    audit["act_ctx"]["actor"] = principal["username"]
                    audit["act_ctx"]["actor_role"] = principal["role_id"]
                    audit["action"] = "login_success"
                    audit["category"] = "auth"
                    audit["message"] = f"{principal['username']} signed in ({label})"
                sid, csrf = self.server.sessions.create(f"user:{principal['username']}")
                payload = {
                    "authenticated": True,
                    "csrf_token": csrf,
                    "allow_dev_tokens": svc.allow_dev_tokens,
                    "password_min_length": control.password_min_length(),
                    "user": principal,
                }
                if access_token is not None:
                    payload["access_token"] = access_token
                    payload["expires_at"] = expires_at
                return self.reply_json(
                    200,
                    payload,
                    extra_headers=[self._session_cookie_header(sid)],
                )
            token = body.get("token", "")
            if not self.server.sessions.verify_admin_token(token):
                raise control.Error(401, "invalid_credentials")
            sid, csrf = self.server.sessions.create("operator")
            principal = {**OPERATOR_PRINCIPAL, "permissions": list(OPERATOR_PRINCIPAL["permissions"])}
            if audit is not None:
                audit["actor"] = principal["username"]
                audit["actor_role"] = principal["role_id"]
                audit["act_ctx"]["actor"] = principal["username"]
                audit["act_ctx"]["actor_role"] = principal["role_id"]
                audit["action"] = "login_success"
                audit["category"] = "auth"
                audit["message"] = "operator signed in (token)"
            payload = {
                "authenticated": True,
                "csrf_token": csrf,
                "allow_dev_tokens": svc.allow_dev_tokens,
                "password_min_length": control.password_min_length(),
                "user": principal,
            }
            if wants_token:
                payload["access_token"] = token
            return self.reply_json(
                200,
                payload,
                extra_headers=[self._session_cookie_header(sid)],
            )

        if path == "/api/auth/logout" and self.command == "POST":
            sid, _, principal, bearer_token = self._require_auth(require_csrf=True)
            # Consume the UI's JSON body before closing the TLS socket with the reply.
            self._read_json()
            if sid:
                self.server.sessions.revoke(sid)
            if bearer_token and bearer_token.startswith("pcu_"):
                svc.revoke_user_token(bearer_token)
            audit = getattr(self, "_audit_ctx", None)
            if audit is not None:
                audit["action"] = "logout"
                audit["category"] = "auth"
                audit["message"] = f"{principal['username']} signed out"
            return self.reply_json(
                200,
                {"authenticated": False},
                extra_headers=[self._session_cookie_header("", clear=True)],
            )

        if self.server.sessions.named_only and self.command == "POST" and path.startswith("/api/logging/"):
            # A production console has no authority to redirect audit records
            # to arbitrary network destinations or purge them through HTTP.
            remaining = self._body_length()
            while remaining:
                chunk = self.rfile.read(min(remaining, 16384))
                control.check(chunk, "invalid_request")
                remaining -= len(chunk)
            self._require_auth(require_csrf=True)
            raise control.Error(403, "audit_policy_managed_externally")
        if svc.ledger.private_mode and (path == "/api/artifacts" or path.startswith("/api/artifacts/")):
            # Discard a bounded body without parsing or persisting it. Closing
            # TLS with unread records can hide the refusal behind a TCP reset.
            if self.command == "POST":
                remaining = self._body_length()
                while remaining:
                    chunk = self.rfile.read(min(remaining, 16384))
                    control.check(chunk, "invalid_request")
                    remaining -= len(chunk)
            raise control.Error(404, "not_found")
        if self.command == "GET":
            if path == "/api/studio/config":
                _, _, principal, _ = self._require_auth(require_csrf=False, permission="studio:sync_read")
                return self.reply_json(200, svc.get_studio_config(principal))
            if path == "/api/roles":
                self._require_auth(require_csrf=False, permission="users:manage")
                return self.reply_json(200, svc.list_roles())
            if path == "/api/users":
                self._require_auth(require_csrf=False, permission="users:manage")
                return self.reply_json(200, svc.list_users())
            if path == "/api/logging/config":
                self._require_auth(require_csrf=False, permission="logging:manage")
                return self.reply_json(200, svc.get_logging_config())
            self._require_auth(require_csrf=False, permission="overview:read")
            if path == "/api/logs":
                limit_str = query.get("limit", ["200"])[0]
                offset_str = query.get("offset", ["0"])[0]
                control.check(limit_str.isdigit() and offset_str.isdigit(), "invalid_number")
                return self.reply_json(200, svc.list_logs(
                    level=query.get("level", [None])[0],
                    source=query.get("source", [None])[0],
                    category=query.get("category", [None])[0],
                    action=query.get("action", [None])[0],
                    actor=query.get("actor", [None])[0],
                    run_id=query.get("run_id", [None])[0],
                    agent=query.get("agent", [None])[0],
                    search=query.get("search", [None])[0],
                    store=query.get("store", ["active"])[0],
                    limit=int(limit_str),
                    offset=int(offset_str),
                ))
            if path == "/api/overview":
                return self.reply_json(200, svc.overview())
            if path == "/api/updates":
                return self.reply_json(200, svc.get_updates())
            if path == "/api/authority":
                return self.reply_json(200, svc.authority_status())
            if path == "/api/agents":
                return self.reply_json(200, svc.list_agents())
            if path == "/api/runs":
                limit_str = query.get("limit", ["200"])[0]
                control.check(limit_str.isdigit(), "invalid_number")
                return self.reply_json(200, svc.list_runs(
                    state=query.get("state", [None])[0],
                    os_name=query.get("os", [None])[0],
                    pool=query.get("pool", [None])[0],
                    limit=int(limit_str),
                ))
            if path.startswith("/api/runs/"):
                run_id = path[len("/api/runs/"):]
                control.check("/" not in run_id, "not_found", 404)
                return self.reply_json(200, svc.get_run(run_id))
            if path == "/api/schedules":
                return self.reply_json(200, svc.list_schedules())
            if path == "/api/jobs":
                return self.reply_json(200, svc.list_jobs())
            if path == "/api/releases" and svc.ledger.private_mode:
                with svc.ledger.transaction() as (db, now):
                    entries = control.catalog_rows(db)
                return self.reply_json(200, {"server_time": int(now), "releases": entries})
            if path == "/api/artifacts":
                return self.reply_json(200, svc.list_artifacts())
            if path.startswith("/api/artifacts/"):
                parts = path.split("/")
                if len(parts) == 4:
                    return self.reply_json(200, svc.get_artifact(parts[3]))
                if len(parts) == 5:
                    raw = svc.read_artifact_file(parts[3], parts[4])
                    return self.reply_bytes(200, raw, "application/json; charset=utf-8")
                raise control.Error(404, "not_found")
            if path == "/api/events":
                limit_str = query.get("limit", ["200"])[0]
                control.check(limit_str.isdigit(), "invalid_number")
                return self.reply_json(200, svc.list_events(
                    action=query.get("action", [None])[0],
                    run_id=query.get("run_id", [None])[0],
                    agent=query.get("agent", [None])[0],
                    limit=int(limit_str),
                ))
            raise control.Error(404, "not_found")

        if self.command == "POST":
            if path == "/api/studio/config":
                _, _, principal, _ = self._require_auth(require_csrf=True, permission="studio:sync_write")
                return self.reply_json(200, svc.save_studio_config(principal, self._read_json()))
            if path == "/api/logging/config":
                _, _, principal, _ = self._require_auth(require_csrf=True, permission="logging:manage")
                status_code, payload = svc.save_logging_config(principal, self._read_json())
                return self.reply_json(status_code, payload)
            if path == "/api/logging/test":
                self._require_auth(require_csrf=True, permission="logging:manage")
                return self.reply_json(200, svc.test_logging_config(self._read_json()))
            if path == "/api/logging/migrate":
                _, _, principal, _ = self._require_auth(require_csrf=True, permission="logging:manage")
                status_code, payload = svc.migrate_logging_store(principal, self._read_json())
                return self.reply_json(status_code, payload)
            if path == "/api/logging/purge":
                _, _, principal, _ = self._require_auth(require_csrf=True, permission="logging:manage")
                return self.reply_json(200, svc.purge_logs(principal, self._read_json()))
            if path == "/api/roles":
                self._require_auth(require_csrf=True, permission="users:manage")
                return self.reply_json(200, svc.save_role(self._read_json()))
            if path.startswith("/api/roles/") and path.endswith("/delete"):
                self._require_auth(require_csrf=True, permission="users:manage")
                self._read_json()
                role_id = path[len("/api/roles/"):-len("/delete")]
                control.check("/" not in role_id, "not_found", 404)
                return self.reply_json(200, svc.delete_role(role_id))
            if path == "/api/users":
                self._require_auth(require_csrf=True, permission="users:manage")
                return self.reply_json(200, svc.create_user(self._read_json()))
            if path.startswith("/api/users/") and path.endswith("/update"):
                _, _, principal, _ = self._require_auth(require_csrf=True, permission="users:manage")
                uname = path[len("/api/users/"):-len("/update")]
                control.check("/" not in uname, "not_found", 404)
                updated, should_revoke = svc.update_user(
                    uname, self._read_json(), actor_username=principal["username"]
                )
                if should_revoke:
                    self.server.sessions.revoke_user(uname)
                return self.reply_json(200, updated)
            if path.startswith("/api/users/") and path.endswith("/password"):
                self._require_auth(require_csrf=True, permission="users:manage")
                uname = path[len("/api/users/"):-len("/password")]
                control.check("/" not in uname, "not_found", 404)
                res = svc.set_user_password(uname, self._read_json())
                self.server.sessions.revoke_user(uname)
                return self.reply_json(200, res)
            if path.startswith("/api/users/") and path.endswith("/delete"):
                _, _, principal, _ = self._require_auth(require_csrf=True, permission="users:manage")
                self._read_json()
                uname = path[len("/api/users/"):-len("/delete")]
                control.check("/" not in uname, "not_found", 404)
                res = svc.delete_user(uname, actor_username=principal["username"])
                self.server.sessions.revoke_user(uname)
                return self.reply_json(200, res)
            if path == "/api/updates/check":
                self._require_auth(require_csrf=True, permission="overview:read")
                self._read_json()
                audit = getattr(self, "_audit_ctx", None)
                if audit is not None:
                    audit["action"] = "update_check"
                    audit["category"] = "system"
                    audit["message"] = "Checked for PipeCraft software updates"
                return self.reply_json(200, svc.check_updates())
            if path == "/api/agents/allow":
                self._require_auth(require_csrf=True, permission="agents:write")
                return self.reply_json(200, svc.allow_agent(self._read_json()))
            if path == "/api/pools/policy":
                self._require_auth(require_csrf=True, permission="agents:write")
                return self.reply_json(200, svc.set_pool_policy(self._read_json()))
            if path.startswith("/api/agents/") and path.endswith("/revoke"):
                self._require_auth(require_csrf=True, permission="agents:write")
                self._read_json()
                agent_id = path[len("/api/agents/"):-len("/revoke")]
                control.check("/" not in agent_id, "not_found", 404)
                return self.reply_json(200, svc.revoke_agent(agent_id))
            if path.startswith("/api/agents/") and path.endswith("/weight"):
                self._require_auth(require_csrf=True, permission="agents:write")
                agent_id = path[len("/api/agents/"):-len("/weight")]
                control.check("/" not in agent_id, "not_found", 404)
                return self.reply_json(200, svc.set_agent_weight(agent_id, self._read_json()))
            if path.startswith("/api/agents/") and path.endswith("/drain"):
                self._require_auth(require_csrf=True, permission="agents:write")
                self._read_json()
                agent_id = path[len("/api/agents/"):-len("/drain")]
                control.check("/" not in agent_id, "not_found", 404)
                return self.reply_json(200, svc.set_agent_draining(agent_id, True))
            if path.startswith("/api/agents/") and path.endswith("/undrain"):
                self._require_auth(require_csrf=True, permission="agents:write")
                self._read_json()
                agent_id = path[len("/api/agents/"):-len("/undrain")]
                control.check("/" not in agent_id, "not_found", 404)
                return self.reply_json(200, svc.set_agent_draining(agent_id, False))
            if path == "/api/runs/enqueue":
                self._require_auth(require_csrf=True, permission="runs:write")
                return self.reply_json(200, svc.enqueue_run(self._read_json()))
            if path.startswith("/api/runs/") and path.endswith("/cancel"):
                self._require_auth(require_csrf=True, permission="runs:write")
                self._read_json()
                run_id = path[len("/api/runs/"):-len("/cancel")]
                control.check("/" not in run_id, "not_found", 404)
                return self.reply_json(200, svc.cancel_run(run_id))
            if path == "/api/schedules":
                self._require_auth(require_csrf=True, permission="schedules:write")
                return self.reply_json(200, svc.create_schedule(self._read_json()))
            if path == "/api/jobs":
                self._require_auth(require_csrf=True, permission="jobs:write")
                return self.reply_json(200, svc.register_job(self._read_json()))
            if path == "/api/releases/revoke":
                self._require_auth(require_csrf=True, permission="jobs:write")
                return self.reply_json(200, svc.revoke_release(self._read_json()))
            if path == "/api/artifacts":
                self._require_auth(require_csrf=True, permission="artifacts:write")
                return self.reply_json(200, svc.push_artifact(self._read_json()))
            if path.startswith("/api/jobs/") and path.endswith("/delete"):
                self._require_auth(require_csrf=True, permission="jobs:write")
                self._read_json()
                jid = path[len("/api/jobs/"):-len("/delete")]
                control.check("/" not in jid, "not_found", 404)
                return self.reply_json(200, svc.delete_job(jid))
            if path.startswith("/api/schedules/") and path.endswith("/pause"):
                self._require_auth(require_csrf=True, permission="schedules:write")
                self._read_json()
                sid = path[len("/api/schedules/"):-len("/pause")]
                control.check("/" not in sid, "not_found", 404)
                return self.reply_json(200, svc.set_schedule_enabled(sid, False))
            if path.startswith("/api/schedules/") and path.endswith("/resume"):
                self._require_auth(require_csrf=True, permission="schedules:write")
                self._read_json()
                sid = path[len("/api/schedules/"):-len("/resume")]
                control.check("/" not in sid, "not_found", 404)
                return self.reply_json(200, svc.set_schedule_enabled(sid, True))
            self._require_auth(require_csrf=True)
            raise control.Error(404, "not_found")

        raise control.Error(405, "wrong_method")

    def _dispatch(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            return self._handle_api(parsed)
        if self.command in ("GET", "HEAD") and parsed.path in STATIC_FILES:
            filename, content_type = STATIC_FILES[parsed.path]
            data = (UI_DIR / filename).read_bytes()
            return self.reply_bytes(200, data, content_type)
        raise control.Error(404, "not_found")

    def do_GET(self):
        parsed = urlparse(self.path or "/")
        is_api = parsed.path.startswith("/api/")
        if not is_api:
            self._audit_ctx = None
            try:
                self._dispatch()
            except control.Error as exc:
                self.reply_json(exc.status, {"error": exc.code})
            except (OSError, sqlite3.Error):
                self.reply_json(503, {"error": "unavailable"})
            return

        t0 = time.monotonic()
        client_ip = self.client_address[0] if self.client_address else None
        with log_store.actor_context(client_ip=client_ip, source="control_center") as act_ctx:
            self._audit_ctx = {
                "act_ctx": act_ctx,
                "actor": None,
                "actor_role": None,
                "attempted_actor": None,
                "status": 500,
                "action": None,
                "category": None,
                "message": None,
                "t0": t0,
                "api_path": parsed.path,
                "client_ip": client_ip,
                "error_code": None,
                "flushed": False,
            }
            try:
                self._dispatch()
            except control.Error as exc:
                self._audit_ctx["error_code"] = exc.code
                payload = {"error": exc.code}
                if exc.code == "invalid_password":
                    payload["password_min_length"] = control.password_min_length()
                self.reply_json(exc.status, payload)
            except (OSError, sqlite3.Error):
                self._audit_ctx["error_code"] = "unavailable"
                self.reply_json(503, {"error": "unavailable"})
            finally:
                self._flush_audit_log()
                self._audit_ctx = None

    do_POST = do_GET
    do_HEAD = do_GET


class ControlCenterServer(ThreadingHTTPServer):
    allow_reuse_address = os.name == "posix"

    def __init__(self, address, service, sessions, tls=None):
        control.check(tls is not None or address[0] == "127.0.0.1", "tls_required_for_non_loopback")
        self.service = service
        self.sessions = sessions
        self.tls = tls
        self.slots = threading.BoundedSemaphore(64)
        super().__init__(address, ConsoleHandler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def finish_request(self, request, client_address):
        request.settimeout(15)
        if self.tls is None:
            super().finish_request(request, client_address)
        else:
            with self.tls.wrap_socket(request, server_side=True) as client:
                super().finish_request(client, client_address)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):
            print("control center request failed", file=sys.stderr)


def build_server_tls(cert, key):
    if not (cert or key):
        return None
    control.check(bool(cert and key), "tls_cert_and_key_required")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def ensure_db_initialized(db_path):
    """Initialize or validate the same authority used by the scheduler."""
    ledger = control.Ledger(db_path)
    if not ledger.private_mode:
        ledger.path.parent.mkdir(parents=True, exist_ok=True)
    with ledger.transaction(create=True):
        pass


def seed_demo_data(ledger, agent_token):
    """Seed realistic multi-OS demo data so the Control Center is immediately useful."""
    digest_orders = "a" * 64
    digest_regional = "b" * 64
    digest_unicode = "c" * 64
    ledger.allow("win-prod-01", ("acme", "prod", "batch"), "token", agent_token)
    ledger.allow("lin-prod-01", ("acme", "prod", "batch"), "token", agent_token + b"-lin1")
    ledger.allow("lin-qa-01", ("acme", "qa", "default"), "token", agent_token + b"-lin2")

    # Register simulated fleet state + sample runs/schedules
    ledger.request("win-prod-01", "token", agent_token, "POST", "/agents/register", {
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "volume": "1" * 32, "os": "windows", "arch": "x86_64", "runtime": "csv-v1", "binding": "v1",
        "metrics": {"cpu_pct_x10": 384, "ram_used_mb": 9830, "ram_total_mb": 16384, "cpu_cores": 8},
    })
    ledger.request("lin-prod-01", "token", agent_token + b"-lin1", "POST", "/agents/register", {
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "volume": "2" * 32, "os": "linux", "arch": "x86_64", "runtime": "csv-v1", "binding": "v1",
        "metrics": {"cpu_pct_x10": 726, "ram_used_mb": 12492, "ram_total_mb": 16384, "load_1m_x100": 248, "cpu_cores": 4},
    })
    ledger.request("lin-qa-01", "token", agent_token + b"-lin2", "POST", "/agents/register", {
        "tenant": "acme", "environment": "qa", "pool": "default",
        "volume": "3" * 32, "os": "linux", "arch": "x86_64", "runtime": "csv-v1", "binding": "v2",
        "metrics": {"cpu_pct_x10": 142, "ram_used_mb": 2662, "ram_total_mb": 8192, "load_1m_x100": 35, "cpu_cores": 4},
    })

    svc = ControlCenterService(ledger, allow_dev_tokens=True)
    svc.set_agent_weight("win-prod-01", {"weight": 2})
    svc.set_pool_policy({
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "strategy": "weighted", "grace_seconds": 5, "online_window_seconds": 30,
    })
    svc.register_job({
        "job_id": "order-routing",
        "name": "Order Routing (Paid vs Pending)",
        "digest": digest_orders,
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "binding": "v1", "os": "any",
        "description": "Filters paid orders, computes unit prices, and routes pending rows to rejects.",
    })
    svc.register_job({
        "job_id": "regional-totals",
        "name": "Regional Revenue Rollup",
        "digest": digest_regional,
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "binding": "v1", "os": "linux",
        "description": "Aggregates regional revenue totals for nightly finance export.",
    })
    svc.register_job({
        "job_id": "unicode-international",
        "name": "International Unicode Export",
        "digest": digest_unicode,
        "tenant": "acme", "environment": "qa", "pool": "default",
        "binding": "v2", "os": "any",
        "description": "Validates UTF-8 multilingual CSV ingestion and deterministic export.",
    })
    svc.create_schedule({
        "schedule_id": "hourly-orders",
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "digest": digest_orders, "binding": "v1", "os": "any", "every_seconds": 3600,
    })
    svc.create_schedule({
        "schedule_id": "nightly-regional",
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "digest": digest_regional, "binding": "v1", "os": "linux", "every_seconds": 86400,
    })
    svc.set_schedule_enabled("nightly-regional", False)

    # Complete one run on Windows and one on Linux, leave one queued for operator testing
    svc.enqueue_run({
        "run_id": "orders-batch-001",
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "digest": digest_orders, "binding": "v1", "os": "windows",
    })
    claim = ledger.request("win-prod-01", "token", agent_token, "POST", "/runs/claim", {})
    if claim:
        ledger.request("win-prod-01", "token", agent_token, "POST", f"/runs/{claim['run_id']}/permit", {"attempt": 1})
        ledger.request("win-prod-01", "token", agent_token, "POST", f"/runs/{claim['run_id']}/finish", {"attempt": 1, "state": "done"})

    svc.enqueue_run({
        "run_id": "regional-eu-002",
        "tenant": "acme", "environment": "prod", "pool": "batch",
        "digest": digest_regional, "binding": "v1", "os": "linux",
    })
    claim = ledger.request("lin-prod-01", "token", agent_token + b"-lin1", "POST", "/runs/claim", {})
    if claim:
        ledger.request("lin-prod-01", "token", agent_token + b"-lin1", "POST", f"/runs/{claim['run_id']}/permit", {"attempt": 1})
        ledger.request("lin-prod-01", "token", agent_token + b"-lin1", "POST", f"/runs/{claim['run_id']}/finish", {"attempt": 1, "state": "done"})

    svc.enqueue_run({
        "run_id": "unicode-export-003",
        "tenant": "acme", "environment": "qa", "pool": "default",
        "digest": digest_unicode, "binding": "v2", "os": "any",
    })


def parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = cli.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", allow_abbrev=False, help="Run the Control Center web console")
    serve.add_argument("--db", required=True, help="@path to a PostgreSQL DSN file or a local SQLite filename")
    serve.add_argument("--init-db", action="store_true", help="Initialize --db if it does not yet exist")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8090)
    serve.add_argument("--lease-seconds", type=int, default=60)
    serve.add_argument("--max-attempts", type=int, default=3)
    serve.add_argument("--admin-token-file", type=Path, help="Private file containing operator token (16-256 visible ASCII)")
    serve.add_argument("--cert", help="TLS server certificate PEM (required for non-loopback host)")
    serve.add_argument("--key", help="TLS server private key PEM")
    serve.add_argument("--allow-dev-tokens", action="store_true", help="Allow enrolling loopback dev-token agents from UI")

    demo = sub.add_parser("demo", allow_abbrev=False, help="Launch a self-contained loopback demo console with sample fleet data")
    demo.add_argument("--port", type=int, default=8090)
    return cli


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "posix":
        os.umask(0o077)
    args = parser().parse_args()
    try:
        production = os.environ.get("PIPECRAFT_PRODUCTION") == "1"
        if production:
            control.check(args.command == "serve" and args.db.startswith("@")
                          and args.cert and args.key and not args.admin_token_file
                          and not args.allow_dev_tokens and not args.init_db, "production_console_required")
        if args.command == "demo":
            with tempfile.TemporaryDirectory(prefix="pipecraft-cc-demo-") as tmp:
                db_path = Path(tmp) / "demo.db"
                ensure_db_initialized(db_path)
                ledger = control.Ledger(db_path, lease=60, attempts=3)
                admin_token = secrets.token_hex(24)
                seed_demo_data(ledger, secrets.token_hex(24).encode("ascii"))
                checker = update_check.UpdateChecker.from_env(start_background=True)
                service = ControlCenterService(ledger, allow_dev_tokens=True, update_checker=checker)
                sessions = SessionStore(hashlib.sha256(admin_token.encode("ascii")).hexdigest())
                port = control.number(args.port, 1, 65535)
                with ControlCenterServer(("127.0.0.1", port), service, sessions, tls=None) as server:
                    print(f"PipeCraft Control Center (demo): http://127.0.0.1:{port}", flush=True)
                    print(f"Operator token: {admin_token}", flush=True)
                    server.serve_forever()
            return 0

        if args.init_db:
            ensure_db_initialized(args.db)
        ledger = control.Ledger(args.db, args.lease_seconds, args.max_attempts)
        if ledger.private_mode and not args.init_db:
            # Avoid reporting a ready console when its authority is missing.
            with ledger.transaction():
                pass
        tls = build_server_tls(args.cert, args.key)
        if production:
            token = generated = None
        elif args.admin_token_file:
            token = read_token(args.admin_token_file)
            generated = None
        else:
            control.check(args.host == "127.0.0.1", "admin_token_file_required")
            token = secrets.token_hex(24)
            generated = token
        checker = update_check.UpdateChecker.from_env(start_background=True)
        service = ControlCenterService(ledger, allow_dev_tokens=args.allow_dev_tokens, update_checker=checker)
        sessions = SessionStore(None if production else hashlib.sha256(token.encode("ascii")).hexdigest())
        port = control.number(args.port, 1, 65535)
        with ControlCenterServer((args.host, port), service, sessions, tls=tls) as server:
            scheme = "https" if tls else "http"
            print(f"PipeCraft Control Center listening on {scheme}://{args.host}:{port}", file=sys.stderr, flush=True)
            if generated:
                print(f"Generated loopback operator token: {generated}", file=sys.stderr, flush=True)
            control.serve_http(server)
        return 0
    except KeyboardInterrupt:
        return 130
    except control.Error as exc:
        print(json.dumps({"error": exc.code}), file=sys.stderr)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(json.dumps({"error": "unavailable_or_invalid_file"}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
