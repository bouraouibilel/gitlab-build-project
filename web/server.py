#!/usr/bin/env python3
"""
Serveur web leger (bibliotheque standard Python 3) pour configurer les projets TMA,
comparer SonarQube vs ZE (dumpze.sh), suivre l'avancement en direct de chaque action,
overrider sonar_project_key et declencher Build + Sonar via GitLab.

Usage :
  python3 web/server.py
  python3 web/server.py --host 0.0.0.0 --port 8080 --auth-user admin --auth-password secret
"""

from __future__ import annotations

import argparse
import base64
import hmac
import importlib.util
import json
import os
import re
import subprocess
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent

_SPEC = importlib.util.spec_from_file_location("sync_projects", ROOT_DIR / "scripts" / "sync-projects.py")
assert _SPEC and _SPEC.loader
sp = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(sp)

_DEPLOY_SPEC = importlib.util.spec_from_file_location("deploy_manager", ROOT_DIR / "scripts" / "deploy_manager.py")
assert _DEPLOY_SPEC and _DEPLOY_SPEC.loader
dm = importlib.util.module_from_spec(_DEPLOY_SPEC)
_DEPLOY_SPEC.loader.exec_module(dm)

_TOKENS_SPEC = importlib.util.spec_from_file_location("api_tokens", ROOT_DIR / "scripts" / "api_tokens.py")
assert _TOKENS_SPEC and _TOKENS_SPEC.loader
at = importlib.util.module_from_spec(_TOKENS_SPEC)
_TOKENS_SPEC.loader.exec_module(at)

WEB_DIR = Path(__file__).resolve().parent
CONFIG_LOCK = threading.Lock()
STATE_LOCK = threading.Lock()
SYNC_LOCK = threading.Lock()
PROGRESS_LOCK = threading.Lock()
DEPLOY_CONFIG_LOCK = threading.Lock()
DEPLOY_STATE_LOCK = threading.Lock()
DEPLOY_PROGRESS_LOCK = threading.Lock()
TOKENS_LOCK = threading.Lock()
PIPELINE_POLL_LOCK = threading.Lock()
PIPELINE_LAST_POLLED: dict[str, float] = {}
PIPELINE_POLLING_ACTIVE: set[str] = set()

CONFIG_PATH = sp.DEFAULT_CONFIG_PATH
ZE_ENV_PATH = sp.DEFAULT_ZE_ENV_PATH
STATE_PATH = sp.DEFAULT_STATE_PATH
LOG_PATH = sp.DEFAULT_LOG_PATH
DEPLOY_CONFIG_PATH = dm.DEFAULT_DEPLOY_CONFIG_PATH
DEPLOY_STATE_PATH = dm.DEFAULT_DEPLOY_STATE_PATH
TOKENS_PATH = at.DEFAULT_TOKENS_PATH

DEPLOY_PROGRESS: dict[str, Any] = {
    "running": False,
    "profile_id": "",
    "profile_name": "",
    "server_name": "",
    "version": "",
    "dry_run": False,
    "step": "",
    "percent": 0,
    "detail": "",
    "started_at": "",
    "finished_at": "",
    "status": "",
    "logs": [],
}

AUTH_USER = ""
AUTH_PASSWORD = ""
BASE_PATH = ""

PROGRESS_STATE: dict[str, Any] = {
    "active_task": None,
    "projects": {},
}

MASKED_GLOBAL_TOKENS = (
    ("gitlab_api_token", "has_gitlab_api_token"),
    ("ai_api_key", "has_ai_api_key"),
)

ZE_UI_TO_ENV = {
    "ze_sftp_host": "ZE_SFTP_HOST",
    "ze_sftp_port": "ZE_SFTP_PORT",
    "ze_sftp_user": "ZE_SFTP_USER",
    "ze_sftp_password": "ZE_SFTP_PASSWORD",
    "ze_ssh_key_path": "ZE_SSH_KEY_PATH",
    "ze_list_pattern": "ZE_LIST_PATTERN",
}


def slugify_id(name: str) -> str:
    slug = re.sub(r"[^a-z0-9\-]+", "-", name.strip().lower()).strip("-")
    return slug or f"proj-{int(time.time())}"


def set_project_progress(
    proj_id: str,
    action: str,
    step: str,
    percent: int,
    detail: str,
    running: bool = True,
) -> None:
    with PROGRESS_LOCK:
        prev = PROGRESS_STATE["projects"].get(proj_id, {})
        PROGRESS_STATE["projects"][proj_id] = {
            "action": action,
            "step": step,
            "percent": max(0, min(100, int(percent))),
            "detail": detail,
            "running": running,
            "started_at": prev.get("started_at") if running and prev.get("running") else sp.utc_now_iso(),
            "updated_at": sp.utc_now_iso(),
        }


def set_active_task(
    name: str | None,
    step: str = "",
    percent: int = 0,
    detail: str = "",
    running: bool = False,
) -> None:
    with PROGRESS_LOCK:
        if not name:
            PROGRESS_STATE["active_task"] = None
            return
        prev = PROGRESS_STATE["active_task"] or {}
        PROGRESS_STATE["active_task"] = {
            "name": name,
            "step": step,
            "percent": max(0, min(100, int(percent))),
            "detail": detail,
            "running": running,
            "started_at": prev.get("started_at") if running and prev.get("running") else sp.utc_now_iso(),
            "updated_at": sp.utc_now_iso(),
        }


def snapshot_progress() -> dict[str, Any]:
    with PROGRESS_LOCK:
        return {
            "active_task": dict(PROGRESS_STATE["active_task"]) if PROGRESS_STATE["active_task"] else None,
            "projects": {k: dict(v) for k, v in PROGRESS_STATE["projects"].items()},
        }


def update_project_state_atomic(proj_id: str, mutator: Any) -> dict[str, Any]:
    with STATE_LOCK:
        state = sp.load_state(STATE_PATH)
        proj_state = state["projects"].setdefault(proj_id, {})
        mutator(proj_state)
        sp.save_state(state, STATE_PATH)
        return state


def mask_config_for_ui(cfg: dict[str, Any]) -> dict[str, Any]:
    g = dict(cfg.get("global", {}))
    for tok_key, flag_key in MASKED_GLOBAL_TOKENS:
        g[flag_key] = bool(g.get(tok_key))
        g[tok_key] = ""

    masked_servers = []
    for srv in g.get("sonar_servers") or []:
        sc = dict(srv)
        sc["has_token"] = bool(sc.get("token"))
        sc["token"] = ""
        masked_servers.append(sc)
    g["sonar_servers"] = masked_servers

    ze = sp.load_ze_env(ZE_ENV_PATH)
    g["ze_sftp_host"] = ze.get("ZE_SFTP_HOST", "")
    port_raw = ze.get("ZE_SFTP_PORT", "822")
    g["ze_sftp_port"] = int(port_raw) if str(port_raw).isdigit() else 822
    g["ze_sftp_user"] = ze.get("ZE_SFTP_USER", "")
    g["has_ze_sftp_password"] = bool(ze.get("ZE_SFTP_PASSWORD"))
    g["ze_sftp_password"] = ""
    g["ze_ssh_key_path"] = ze.get("ZE_SSH_KEY_PATH", "")
    g["ze_list_pattern"] = ze.get("ZE_LIST_PATTERN", "")

    projects = []
    for p in cfg.get("projects", []):
        pc = dict(p)
        pc["has_trigger_token"] = bool(pc.get("gitlab_trigger_token"))
        pc["gitlab_trigger_token"] = ""
        projects.append(pc)
    return {"global": g, "projects": projects}


def read_tail_logs(max_lines: int = 100) -> list[str]:
    if not LOG_PATH.exists():
        return []
    lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[-max_lines:]


def run_check_all_job() -> dict[str, Any]:
    with CONFIG_LOCK:
        cfg = sp.load_config(CONFIG_PATH)
    projects = cfg.get("projects", [])
    total = max(1, len(projects))
    set_active_task("Vérification Sonar vs ZE", "Listage ZE", 10, "Interrogation de la zone d'échange...", True)

    all_dumps_cache: list[str] | None = None
    if projects and any(p.get("ze_pattern") for p in projects):
        try:
            all_dumps_cache = sp.list_ze_dumps(cfg["global"], pattern=None, ze_env_path=ZE_ENV_PATH)
        except Exception:
            all_dumps_cache = None

    results: dict[str, Any] = {}
    for idx, proj in enumerate(projects):
        pid = proj["id"]
        pname = proj.get("name", pid)
        base_pct = int(15 + (idx / total) * 80)
        set_active_task("Vérification Sonar vs ZE", f"{pname} ({idx + 1}/{len(projects)})", base_pct, f"Vérification de {pname}...", True)
        set_project_progress(pid, "check", "Vérification en cours", 25, "Interrogation SonarQube & ZE...", True)

        vc = sp.check_project_versions(
            cfg["global"],
            proj,
            state=None,
            ze_env_path=ZE_ENV_PATH,
            all_dumps_cache=all_dumps_cache,
            progress_cb=lambda step, pct, detail, _pid=pid: set_project_progress(_pid, "check", step, pct, detail, True),
        )
        results[pid] = vc
        update_project_state_atomic(pid, lambda ps, _vc=vc: ps.__setitem__("version_check", _vc))
        summary = f"Nouvelle version : {vc['suggested_version']}" if vc.get("has_new_version") else "À jour / Vérifié"
        set_project_progress(pid, "check", "Terminé", 100, summary, False)

    set_active_task("Vérification Sonar vs ZE", "Terminé", 100, f"{len(projects)} projet(s) vérifié(s).", False)
    with STATE_LOCK:
        state = sp.load_state(STATE_PATH)
    return {"results": results, "state": state.get("projects", {})}


def run_sync_all_job(force: bool = False) -> dict[str, Any]:
    if not SYNC_LOCK.acquire(blocking=False):
        raise RuntimeError("Une synchronisation est deja en cours.")
    try:
        with CONFIG_LOCK:
            cfg = sp.load_config(CONFIG_PATH)
        enabled = [p for p in cfg.get("projects", []) if p.get("enabled", True)]
        set_active_task("Synchronisation globale", "Démarrage", 5, f"{len(enabled)} projet(s) actif(s)...", True)

        def on_prog(pid: str, step: str, pct: int, detail: str) -> None:
            is_running = pct < 100
            set_project_progress(pid, "sync", step, pct, detail, is_running)
            set_active_task("Synchronisation globale", f"{pid} — {step}", pct, detail, True)

        with STATE_LOCK:
            results = sp.sync_all_projects(
                CONFIG_PATH,
                STATE_PATH,
                LOG_PATH,
                force=force,
                ze_env_path=ZE_ENV_PATH,
                progress_cb=on_prog,
            )
            state = sp.load_state(STATE_PATH)

        set_active_task("Synchronisation globale", "Terminé", 100, f"{len(results)} projet(s) traité(s).", False)
        return {"results": results, "state": state.get("projects", {})}
    except Exception as exc:
        set_active_task("Synchronisation globale", "Erreur", 100, str(exc), False)
        raise
    finally:
        SYNC_LOCK.release()


def run_single_sync_job(proj_id: str, body: dict[str, Any]) -> dict[str, Any]:
    if not SYNC_LOCK.acquire(blocking=False):
        raise RuntimeError("Une synchronisation est deja en cours.")
    try:
        with CONFIG_LOCK:
            cfg = sp.load_config(CONFIG_PATH)
            project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
        if not project:
            raise LookupError("Projet introuvable")

        set_project_progress(proj_id, "sync", "Initialisation", 5, "Démarrage de la synchronisation...", True)
        with STATE_LOCK:
            state = sp.load_state(STATE_PATH)
            res = sp.sync_single_project(
                cfg["global"],
                project,
                state,
                log_path=LOG_PATH,
                force=bool(body.get("force", False)),
                dump_override=(body.get("ze_dump") or "").strip() or None,
                build_version_override=(body.get("build_version") or "").strip() or None,
                ref_override=(body.get("ref") or "").strip() or None,
                sonar_version_override=(body.get("sonar_version") or "").strip() or None,
                sonar_key_override=(body.get("sonar_project_key") or "").strip() or None,
                sonar_server_ids_override=body.get("sonar_server_ids"),
                pipeline_mode=(body.get("pipeline_mode") or "full").strip(),
                trigger_ci_override=body.get("trigger_ci"),
                ze_env_path=ZE_ENV_PATH,
                progress_cb=lambda step, pct, detail: set_project_progress(proj_id, "sync", step, pct, detail, pct < 100),
                sonar_project_date=(body.get("sonar_project_date") or "").strip() or None,
                steps=body.get("steps") if isinstance(body.get("steps"), list) else None,
            )
            sp.save_state(state, STATE_PATH)
        set_project_progress(proj_id, "sync", "Terminé", 100, f"Statut : {res.get('status')}", False)
        return {"results": [res], "state": state.get("projects", {})}
    except Exception as exc:
        set_project_progress(proj_id, "sync", "Erreur", 100, str(exc), False)
        sp.append_log(LOG_PATH, "ERROR", f"[{proj_id}] {exc}")
        raise
    finally:
        SYNC_LOCK.release()


def run_trigger_ci_job(proj_id: str, body: dict[str, Any]) -> dict[str, Any]:
    with CONFIG_LOCK:
        cfg = sp.load_config(CONFIG_PATH)
        project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
    if not project:
        raise LookupError("Projet introuvable")

    push_ze = bool(body.get("push_ze", False))
    ze_dump = (body.get("ze_dump") or "").strip() or None
    ref_override = (body.get("ref") or "").strip() or None
    version_override = (body.get("build_version") or "").strip() or None
    sonar_version_override = (body.get("sonar_version") or "").strip() or None
    sonar_key_override = (body.get("sonar_project_key") or "").strip() or None
    sonar_project_date = (body.get("sonar_project_date") or "").strip() or None
    maven_alias_override = body.get("maven_alias")
    if maven_alias_override is not None:
        maven_alias_override = str(maven_alias_override).strip() or None
    skip_tests_override = body.get("skip_tests")
    if skip_tests_override is not None:
        skip_tests_override = bool(skip_tests_override)
    previous_version_override = (body.get("previous_version") or "").strip() or None
    sonar_server_ids_override = body.get("sonar_server_ids")
    selected_steps = body.get("steps") if isinstance(body.get("steps"), list) else None
    pipeline_mode = (body.get("pipeline_mode") or "full").strip()
    if pipeline_mode not in ("full", "sonar_only", "custom"):
        pipeline_mode = "full"

    wants_sonar_upload = (selected_steps is None) or ("sonar" in {str(s).strip().lower() for s in selected_steps})
    wants_import_step = (selected_steps is None and pipeline_mode != "sonar_only") or (
        selected_steps is not None and "import" in {str(s).strip().lower() for s in selected_steps}
    )

    # Garde-fou : uniquement si l'etape 'sonar' est demandee, filtrer les serveurs ayant deja cette version
    if wants_sonar_upload:
        target_ver_check = version_override or ref_override or ""
        if not target_ver_check and ze_dump:
            target_ver_check = sp.extract_version_from_ze_path(ze_dump)
        guard = sp.check_version_already_in_sonar(
            cfg["global"],
            project,
            target_version=target_ver_check,
            dump_path=ze_dump or "",
            sonar_key_override=sonar_key_override,
            sonar_version_override=sonar_version_override,
            sonar_server_ids_override=sonar_server_ids_override,
        )
        if guard["already_analyzed"]:
            srv_names = ", ".join(guard["scanned_servers"])
            raise RuntimeError(
                f"Version {guard['version'] or target_ver_check} deja analysee dans SonarQube "
                f"({srv_names}, cle {guard['project_key']}) — relance bloquee."
            )
        if guard["scanned_server_ids"] and guard["missing_server_ids"]:
            sonar_server_ids_override = guard["missing_server_ids"]
            sonar_version_override = None

    if push_ze and ze_dump and wants_import_step:
        if not SYNC_LOCK.acquire(blocking=False):
            raise RuntimeError("Une synchronisation est deja en cours.")
        try:
            set_project_progress(proj_id, "build", "Initialisation", 5, "Préparation de la synchro + build...", True)
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
                res = sp.sync_single_project(
                    cfg["global"],
                    project,
                    state,
                    log_path=LOG_PATH,
                    force=True,
                    dump_override=ze_dump,
                    build_version_override=version_override,
                    ref_override=ref_override,
                    sonar_version_override=sonar_version_override,
                    sonar_key_override=sonar_key_override,
                    sonar_server_ids_override=sonar_server_ids_override,
                    pipeline_mode=pipeline_mode,
                    trigger_ci_override=True,
                    ze_env_path=ZE_ENV_PATH,
                    progress_cb=lambda step, pct, detail: set_project_progress(proj_id, "build", step, pct, detail, pct < 100),
                    sonar_project_date=sonar_project_date,
                    steps=selected_steps,
                    maven_alias_override=maven_alias_override,
                    skip_tests_override=skip_tests_override,
                    previous_version_override=previous_version_override,
                )
                sp.save_state(state, STATE_PATH)
            set_project_progress(proj_id, "build", "Terminé", 100, f"Statut : {res.get('status')}", False)
            return {
                "pipeline": res.get("pipeline"),
                "sync_result": res,
                "state": state.get("projects", {}),
            }
        except Exception as exc:
            set_project_progress(proj_id, "build", "Erreur", 100, str(exc), False)
            raise
        finally:
            SYNC_LOCK.release()

    mode_label = "Sonar uniquement" if pipeline_mode == "sonar_only" else "Build + Sonar"
    set_project_progress(proj_id, "build", f"Déclenchement {mode_label}", 40, "Appel API GitLab Pipeline...", True)
    try:
        with STATE_LOCK:
            state = sp.load_state(STATE_PATH)
            proj_state = state["projects"].setdefault(proj_id, {})
            vc = proj_state.get("version_check") or {}
            eff_version = (
                version_override
                or ref_override
                or vc.get("suggested_version")
                or proj_state.get("last_detected_ref")
                or None
            )
            eff_ref = ref_override or eff_version or None
            eff_prev_ver = previous_version_override or sp.resolve_previous_sonar_version(
                proj_state, eff_version or eff_ref or ""
            ) or None
            deploy_ci_vars: dict[str, str] | None = None
            wants_deploy_step = selected_steps is not None and "deploy" in {
                str(s).strip().lower() for s in selected_steps
            }
            if wants_deploy_step:
                deploy_ci_vars = _resolve_deploy_ci_vars(proj_id, body)
            pipeline = sp.trigger_gitlab_pipeline(
                cfg["global"],
                project,
                ref_override=eff_ref,
                version_override=eff_version,
                sonar_version_override=sonar_version_override,
                sonar_key_override=sonar_key_override,
                sonar_server_ids_override=sonar_server_ids_override,
                pipeline_mode=pipeline_mode,
                ze_dump_path=ze_dump if (push_ze and wants_import_step) else None,
                sonar_project_date=sonar_project_date,
                steps=selected_steps,
                maven_alias_override=maven_alias_override,
                skip_tests_override=skip_tests_override,
                previous_version_override=eff_prev_ver,
                deploy_vars=deploy_ci_vars,
            )
            resolved_servers = sp.resolve_project_sonar_servers(
                cfg["global"],
                project,
                server_ids_override=sonar_server_ids_override or sonar_version_override,
            )
            ci_proj_used, _, _ = sp.resolve_ci_project_target(cfg["global"], project)
            proj_state["last_pipeline_id"] = pipeline.get("id")
            proj_state["last_pipeline_url"] = pipeline.get("web_url", "")
            proj_state["last_pipeline_at"] = sp.utc_now_iso()
            proj_state["last_pipeline_ci_project"] = ci_proj_used
            proj_state["last_pipeline_mode"] = pipeline_mode
            proj_state["last_pipeline_version"] = eff_version or eff_ref or ""
            proj_state["last_pipeline_status"] = sp._normalize_gitlab_status(pipeline.get("status"))
            proj_state["last_pipeline_sonar_servers"] = [
                {"id": s["id"], "name": s.get("name") or s["id"], "url": s.get("url", "")}
                for s in resolved_servers
            ]
            proj_state["last_pipeline_steps"] = sp.build_initial_pipeline_steps(
                pipeline_mode, resolved_servers, selected_steps=selected_steps
            )
            proj_state["last_pipeline_error"] = ""
            sp.record_pipeline_history_entry(
                proj_state,
                {
                    "pipeline_id": pipeline.get("id"),
                    "web_url": pipeline.get("web_url", ""),
                    "version": eff_version or eff_ref or "",
                    "ref": eff_ref or eff_version or "",
                    "mode": pipeline_mode,
                    "status": proj_state["last_pipeline_status"],
                    "created_at": proj_state["last_pipeline_at"],
                    "updated_at": proj_state["last_pipeline_at"],
                    "ci_project": ci_proj_used,
                    "maven_alias": maven_alias_override or project.get("default_maven_alias") or "",
                    "sonar_servers": proj_state["last_pipeline_sonar_servers"],
                    "steps": proj_state["last_pipeline_steps"],
                    "error": "",
                },
            )
            proj_state["last_status"] = "SONAR_ONLY_TRIGGERED" if pipeline_mode == "sonar_only" else "CI_TRIGGERED"
            proj_state["last_error"] = ""
            sp.save_state(state, STATE_PATH)

        sp.append_log(
            LOG_PATH,
            "INFO",
            f"[{project.get('name')}] Pipeline {mode_label} declenche (version={eff_version}, servers={sonar_server_ids_override or project.get('sonar_server_ids')}, key={sonar_key_override or project.get('sonar_project_key') or 'auto'}) : "
            f"{pipeline.get('web_url', pipeline.get('id'))}",
        )
        set_project_progress(proj_id, "build", "Terminé", 100, f"Pipeline #{pipeline.get('id')} ({mode_label}) déclenché.", False)
        return {"pipeline": pipeline, "state": state.get("projects", {})}
    except Exception as exc:
        set_project_progress(proj_id, "build", "Erreur", 100, str(exc), False)
        sp.append_log(LOG_PATH, "ERROR", f"[{project.get('name')}] Trigger CI echoue : {exc}")
        raise


def refresh_project_pipeline_status(
    proj_id: str,
    pipeline_id_override: Any = None,
) -> dict[str, Any]:
    with CONFIG_LOCK:
        cfg = sp.load_config(CONFIG_PATH)
        project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
    if not project:
        raise LookupError("Projet introuvable")

    with STATE_LOCK:
        state = sp.load_state(STATE_PATH)
        proj_state = state.get("projects", {}).get(proj_id, {})
        hist_entry = None
        if pipeline_id_override is not None and str(pipeline_id_override).strip():
            target_pid_str = str(pipeline_id_override).strip()
            for item in proj_state.get("pipeline_history") or []:
                if str(item.get("pipeline_id")) == target_pid_str:
                    hist_entry = item
                    break
            pipeline_id = target_pid_str
            pipeline_mode = (hist_entry or {}).get("mode") or proj_state.get("last_pipeline_mode") or "full"
            sonar_servers = (hist_entry or {}).get("sonar_servers") or proj_state.get("last_pipeline_sonar_servers") or None
            ci_project_path = (hist_entry or {}).get("ci_project") or proj_state.get("last_pipeline_ci_project") or None
        else:
            pipeline_id = proj_state.get("last_pipeline_id")
            pipeline_mode = proj_state.get("last_pipeline_mode") or "full"
            sonar_servers = proj_state.get("last_pipeline_sonar_servers") or None
            ci_project_path = proj_state.get("last_pipeline_ci_project") or None

    if not pipeline_id:
        raise ValueError("Aucun pipeline GitLab n'a encore été déclenché pour ce projet.")

    res = sp.fetch_gitlab_pipeline_status(
        cfg["global"],
        project,
        pipeline_id=pipeline_id,
        pipeline_mode=pipeline_mode,
        sonar_servers=sonar_servers,
        ci_project_path=ci_project_path,
    )

    with STATE_LOCK:
        state = sp.load_state(STATE_PATH)
        ps = state["projects"].setdefault(proj_id, {})
        is_latest = str(ps.get("last_pipeline_id")) == str(pipeline_id)
        if is_latest:
            ps["last_pipeline_status"] = res.get("status", ps.get("last_pipeline_status", "unknown"))
            if res.get("web_url"):
                ps["last_pipeline_url"] = res["web_url"]
            ps["last_pipeline_steps"] = res.get("steps", [])
            ps["last_pipeline_updated_at"] = res.get("updated_at", sp.utc_now_iso())
            ps["last_pipeline_error"] = res.get("error", "")
        sp.record_pipeline_history_entry(
            ps,
            {
                "pipeline_id": pipeline_id,
                "web_url": res.get("web_url") or (ps.get("last_pipeline_url") if is_latest else ""),
                "version": (hist_entry or {}).get("version") or (ps.get("last_pipeline_version") if is_latest else ""),
                "ref": (hist_entry or {}).get("ref") or "",
                "mode": pipeline_mode,
                "status": res.get("status", "unknown"),
                "created_at": (hist_entry or {}).get("created_at") or (ps.get("last_pipeline_at") if is_latest else sp.utc_now_iso()),
                "updated_at": res.get("updated_at", sp.utc_now_iso()),
                "ci_project": ci_project_path or "",
                "sonar_servers": sonar_servers,
                "steps": res.get("steps", []),
                "error": res.get("error", ""),
            },
        )
        sp.save_state(state, STATE_PATH)
        all_state = state.get("projects", {})

    return {"pipeline_status": res, "state": all_state}


def trigger_active_pipelines_refresh_async(min_interval_sec: float = 4.0) -> None:
    with CONFIG_LOCK:
        cfg = sp.load_config(CONFIG_PATH)
    if not (cfg.get("global", {}).get("gitlab_api_token") or "").strip():
        return
    with STATE_LOCK:
        state = sp.load_state(STATE_PATH)
    projects_state = state.get("projects", {})
    now = time.time()

    for proj in cfg.get("projects", []):
        pid = proj.get("id")
        if not pid:
            continue
        ps = projects_state.get(pid) or {}
        if not ps.get("last_pipeline_id"):
            continue
        pstatus = str(ps.get("last_pipeline_status") or "pending").lower()
        if pstatus in sp.PIPELINE_TERMINAL_STATUSES:
            continue

        with PIPELINE_POLL_LOCK:
            if pid in PIPELINE_POLLING_ACTIVE:
                continue
            if now - PIPELINE_LAST_POLLED.get(pid, 0.0) < min_interval_sec:
                continue
            PIPELINE_POLLING_ACTIVE.add(pid)
            PIPELINE_LAST_POLLED[pid] = now

        def _worker(_pid: str = pid) -> None:
            try:
                refresh_project_pipeline_status(_pid)
            except Exception as exc:
                with STATE_LOCK:
                    st = sp.load_state(STATE_PATH)
                    st["projects"].setdefault(_pid, {})["last_pipeline_error"] = str(exc)
                    sp.save_state(st, STATE_PATH)
            finally:
                with PIPELINE_POLL_LOCK:
                    PIPELINE_POLLING_ACTIVE.discard(_pid)

        threading.Thread(target=_worker, daemon=True).start()


def _mask_cmdline_secrets(cmdline: str) -> str:
    """Masque les mots de passe ou tokens eventuels dans une ligne de commande."""
    masked = re.sub(r"(--auth-password(?:=|\s+))(\S+)", r"\1***", cmdline)
    masked = re.sub(r"(SSHPASS=)(\S+)", r"\1***", masked)
    masked = re.sub(r"(PRIVATE-TOKEN[:=]\s*)(\S+)", r"\1***", masked, flags=re.IGNORECASE)
    return masked


def _list_os_processes_attached() -> list[dict[str, Any]]:
    """
    Liste les processus OS attaches a l'outil :
      - le serveur web courant (os.getpid()) et tous ses sous-processus descendants
        (dumpze.sh, sshpass, sftp, scp, ssh, git, etc.)
      - tout autre processus independant executant les scripts de l'outil
        (ex: sync-projects.py lance par cron)
    Compatible Linux (RHEL/AlmaLinux via ps) et Windows (via PowerShell CIM).
    """
    my_pid = os.getpid()
    tool_markers = ("sync-projects.py", "web/server.py", "web\\server.py", "dumpze.sh", "import-tma-zip.sh")
    all_procs: list[dict[str, Any]] = []

    if os.name != "nt":
        try:
            proc = subprocess.run(
                ["ps", "-eo", "pid=,ppid=,stat=,etimes=,pcpu=,pmem=,args="],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    parts = line.strip().split(None, 6)
                    if len(parts) < 7:
                        continue
                    try:
                        pid = int(parts[0])
                        ppid = int(parts[1])
                        etimes = int(parts[3])
                    except ValueError:
                        continue
                    cmd = parts[6].strip()
                    # Ignorer la commande ps elle-meme
                    if pid != my_pid and cmd.startswith("ps -eo pid=,ppid="):
                        continue
                    all_procs.append(
                        {
                            "pid": pid,
                            "ppid": ppid,
                            "state": parts[2],
                            "elapsed_sec": etimes,
                            "cpu": parts[4],
                            "mem": parts[5],
                            "cmd": cmd,
                        }
                    )
        except Exception:
            pass
    else:
        try:
            ps_cmd = (
                "Get-CimInstance Win32_Process | "
                "Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate | "
                "ConvertTo-Json -Compress"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                raw = json.loads(proc.stdout)
                items = raw if isinstance(raw, list) else [raw]
                now_ts = time.time()
                for it in items:
                    pid = int(it.get("ProcessId") or 0)
                    ppid = int(it.get("ParentProcessId") or 0)
                    cmd = str(it.get("CommandLine") or it.get("Name") or "").strip()
                    if not pid or "Get-CimInstance Win32_Process" in cmd:
                        continue
                    elapsed_sec: int | None = None
                    cdate = str(it.get("CreationDate") or "")
                    m_ms = re.search(r"/Date\((\d+)\)/", cdate)
                    if m_ms:
                        elapsed_sec = max(0, int(now_ts - (int(m_ms.group(1)) / 1000.0)))
                    all_procs.append(
                        {
                            "pid": pid,
                            "ppid": ppid,
                            "state": "R",
                            "elapsed_sec": elapsed_sec,
                            "cpu": "-",
                            "mem": "-",
                            "cmd": cmd,
                        }
                    )
        except Exception:
            pass

    if not all_procs:
        return [
            {
                "pid": my_pid,
                "ppid": os.getppid(),
                "role": "server",
                "state": "R",
                "elapsed_sec": None,
                "cpu": "-",
                "mem": "-",
                "cmd": "python3 web/server.py",
            }
        ]

    children_by_ppid: dict[int, list[int]] = {}
    by_pid: dict[int, dict[str, Any]] = {}
    for p in all_procs:
        by_pid[p["pid"]] = p
        children_by_ppid.setdefault(p["ppid"], []).append(p["pid"])

    # Parcours BFS des descendants du processus serveur
    descendant_pids: set[int] = set()
    queue = list(children_by_ppid.get(my_pid, []))
    while queue:
        cid = queue.pop(0)
        if cid in descendant_pids or cid == my_pid:
            continue
        descendant_pids.add(cid)
        queue.extend(children_by_ppid.get(cid, []))

    attached: list[dict[str, Any]] = []
    seen: set[int] = set()
    for p in all_procs:
        pid = p["pid"]
        cmd_lower = p["cmd"].lower()
        role = ""
        if pid == my_pid:
            role = "server"
        elif pid in descendant_pids:
            role = "child"
        elif any(m in cmd_lower for m in tool_markers):
            role = "attached"
        if role and pid not in seen:
            seen.add(pid)
            item = dict(p)
            item["role"] = role
            item["cmd"] = _mask_cmdline_secrets(item["cmd"])
            attached.append(item)

    role_order = {"server": 0, "child": 1, "attached": 2}
    attached.sort(key=lambda x: (role_order.get(x["role"], 9), x["pid"]))
    return attached


def collect_running_processes() -> dict[str, Any]:
    """Combine les processus OS attaches et les taches/pipelines actifs."""
    os_procs = _list_os_processes_attached()
    prog = snapshot_progress()
    internal_tasks: list[dict[str, Any]] = []

    if prog.get("active_task") and prog["active_task"].get("running"):
        t = prog["active_task"]
        internal_tasks.append(
            {
                "kind": "global",
                "target": t.get("name") or "Tâche globale",
                "step": t.get("step") or "",
                "percent": t.get("percent", 0),
                "detail": t.get("detail") or "",
            }
        )

    with CONFIG_LOCK:
        cfg = sp.load_config(CONFIG_PATH)
    proj_names = {p.get("id"): p.get("name", p.get("id")) for p in cfg.get("projects", [])}

    for pid, pinfo in (prog.get("projects") or {}).items():
        if pinfo and pinfo.get("running"):
            internal_tasks.append(
                {
                    "kind": pinfo.get("action") or "task",
                    "target": proj_names.get(pid, pid),
                    "step": pinfo.get("step") or "",
                    "percent": pinfo.get("percent", 0),
                    "detail": pinfo.get("detail") or "",
                }
            )

    with STATE_LOCK:
        state = sp.load_state(STATE_PATH)
    for pid, st in (state.get("projects") or {}).items():
        if st and st.get("last_pipeline_id"):
            pstatus = str(st.get("last_pipeline_status") or "pending").lower()
            if pstatus not in sp.PIPELINE_TERMINAL_STATUSES:
                running_steps = [
                    s.get("label") for s in (st.get("last_pipeline_steps") or [])
                    if s.get("status") == "running"
                ]
                ver_txt = f" · v{st.get('last_pipeline_version')}" if st.get("last_pipeline_version") else ""
                internal_tasks.append(
                    {
                        "kind": "gitlab_pipeline",
                        "target": proj_names.get(pid, pid),
                        "step": f"Pipeline #{st.get('last_pipeline_id')}{ver_txt} ({pstatus})",
                        "percent": None,
                        "detail": ", ".join(running_steps) if running_steps else "En cours sur GitLab CI",
                        "url": st.get("last_pipeline_url") or "",
                    }
                )

    return {
        "server_pid": os.getpid(),
        "os_processes": os_procs,
        "internal_tasks": internal_tasks,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def scheduler_loop(stop_event: threading.Event) -> None:
    # Ne pas lancer de scan ZE au demarrage : attendre le premier intervalle configure
    last_run = time.time()
    while not stop_event.is_set():
        try:
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
            g = cfg.get("global", {})
            enabled = bool(g.get("auto_scheduler_enabled", False))
            interval_sec = max(1, int(g.get("sync_interval_minutes", 15))) * 60
            now = time.time()
            if enabled and (now - last_run >= interval_sec):
                try:
                    run_sync_all_job(force=False)
                    last_run = time.time()
                except RuntimeError:
                    pass
        except Exception as exc:
            sp.append_log(LOG_PATH, "ERROR", f"[Scheduler] {exc}")
        stop_event.wait(10.0)


class AppHandler(BaseHTTPRequestHandler):
    server_version = "TMAGitLabSync/1.2"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _extract_bearer_token(self) -> str:
        x_tok = (self.headers.get("X-API-Token") or "").strip()
        if x_tok:
            return x_tok
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()
        return ""

    def check_auth(self, required_role: str = "builder") -> bool:
        self._auth_ctx = {"auth_type": "none", "role": "admin", "token_name": "", "token_id": ""}
        bearer = self._extract_bearer_token()
        if bearer:
            with TOKENS_LOCK:
                info = at.verify_token(bearer, TOKENS_PATH)
            if not info:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Token API invalide, desactive ou expire."})
                return False
            self._auth_ctx = {
                "auth_type": "token",
                "role": info["role"],
                "token_name": info["name"],
                "token_id": info["id"],
            }
            return self.require_role(required_role)

        # Fallback sur l'authentification HTTP Basic (admin UI)
        has_basic = bool(AUTH_USER or AUTH_PASSWORD)
        if not has_basic:
            with TOKENS_LOCK:
                has_tokens = bool(at.list_tokens(TOKENS_PATH))
            if not has_tokens:
                return True
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Token API requis (Authorization: Bearer ... ou X-API-Token)."})
            return False

        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Basic "):
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header("WWW-Authenticate", 'Basic realm="TMA Sync"')
            self.end_headers()
            return False
        try:
            decoded = base64.b64decode(auth_header[6:]).decode("utf-8")
            user, pwd = decoded.split(":", 1)
        except Exception:
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header("WWW-Authenticate", 'Basic realm="TMA Sync"')
            self.end_headers()
            return False

        if hmac.compare_digest(user, AUTH_USER) and hmac.compare_digest(pwd, AUTH_PASSWORD):
            self._auth_ctx = {"auth_type": "basic", "role": "admin", "token_name": user, "token_id": ""}
            return True
        self.send_response(HTTPStatus.UNAUTHORIZED)
        self.send_header("WWW-Authenticate", 'Basic realm="TMA Sync"')
        self.end_headers()
        return False

    def require_role(self, required_role: str) -> bool:
        ctx = getattr(self, "_auth_ctx", None) or {"role": "builder"}
        actual = str(ctx.get("role") or "builder")
        if at.role_satisfies(actual, required_role):
            return True
        self.send_json(
            HTTPStatus.FORBIDDEN,
            {"error": f"Acces refuse : role '{required_role}' requis (role actuel : '{actual}')."},
        )
        return False

    def send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def _parse_route(self) -> tuple[urllib.parse.ParseResult, str]:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if BASE_PATH:
            if path == BASE_PATH:
                path = "/"
            elif path.startswith(BASE_PATH + "/"):
                path = path[len(BASE_PATH):]
        return parsed, path

    def do_GET(self) -> None:
        parsed, path = self._parse_route()
        if path == "/openapi.json":
            host = self.headers.get("Host") or "localhost:8090"
            proto = self.headers.get("X-Forwarded-Proto") or "http"
            server_url = f"{proto}://{host}{BASE_PATH}"
            raw = json.dumps(build_openapi_spec(server_url), indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
            return

        if not self.check_auth():
            return

        if path in ("/", "/index.html"):
            html_path = WEB_DIR / "index.html"
            data = html_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/auth/me":
            self.send_json(HTTPStatus.OK, getattr(self, "_auth_ctx", {"auth_type": "none", "role": "admin"}))
            return

        if path == "/api/tokens":
            if not self.require_role("admin"):
                return
            with TOKENS_LOCK:
                items = at.list_tokens(TOKENS_PATH)
            self.send_json(HTTPStatus.OK, {"tokens": items})
            return

        if path == "/api/config":
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
            self.send_json(
                HTTPStatus.OK,
                {
                    "config": mask_config_for_ui(cfg),
                    "state": state.get("projects", {}),
                    "progress": snapshot_progress(),
                },
            )
            return

        if path == "/api/deploy/config":
            self.send_json(HTTPStatus.OK, _build_deploy_payload())
            return

        if path == "/api/deploy/status":
            with DEPLOY_STATE_LOCK:
                dstate = dm.load_deploy_state(DEPLOY_STATE_PATH)
            self.send_json(
                HTTPStatus.OK,
                {
                    "progress": snapshot_deploy_progress(),
                    "history": dstate.get("history", []),
                    "server_status": dstate.get("server_status", {}),
                },
            )
            return

        if path == "/api/progress":
            trigger_active_pipelines_refresh_async()
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
            self.send_json(
                HTTPStatus.OK,
                {
                    "progress": snapshot_progress(),
                    "state": state.get("projects", {}),
                    "lines": read_tail_logs(100),
                },
            )
            return

        if path == "/api/logs":
            self.send_json(HTTPStatus.OK, {"lines": read_tail_logs(100)})
            return

        if path == "/api/processes":
            self.send_json(HTTPStatus.OK, collect_running_processes())
            return

        if path == "/api/ze/dumps":
            qs = urllib.parse.parse_qs(parsed.query)
            pattern = (qs.get("pattern", [""])[0] or "").strip() or None
            proj_ctx = (qs.get("project", [""])[0] or "").strip()
            tag = f"[{proj_ctx}] " if proj_ctx else "[test-ze] "
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
            eff_pattern = pattern or cfg["global"].get("ze_list_pattern") or "(defaut)"
            sp.append_log(LOG_PATH, "STEP", f"{tag}Test listage ZE (motif={eff_pattern})...")
            try:
                dumps = sp.list_ze_dumps(cfg["global"], pattern=pattern, ze_env_path=ZE_ENV_PATH)
                items = [{"path": d, "version": sp.extract_version_from_ze_path(d)} for d in dumps]
                sp.append_log(LOG_PATH, "INFO", f"{tag}Test ZE OK : {len(dumps)} livrable(s) trouve(s) pour '{eff_pattern}'.")
                self.send_json(HTTPStatus.OK, {"dumps": dumps, "items": items})
            except Exception as exc:
                sp.append_log(LOG_PATH, "ERROR", f"{tag}Echec test ZE ({eff_pattern}) : {exc}")
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "dumps": [], "items": []})
            return

        if path.startswith("/api/projects/") and path.endswith("/artifacts/download"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/artifacts/download")])
            qs = urllib.parse.parse_qs(parsed.query)
            job_id = (qs.get("job_id", [""])[0] or "").strip()
            req_pid = (qs.get("pipeline_id", [""])[0] or "").strip()
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
            if not project:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                return
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
                proj_state = state.get("projects", {}).get(proj_id, {})
            hist_match = None
            if req_pid:
                for h in proj_state.get("pipeline_history") or []:
                    if str(h.get("pipeline_id")) == req_pid:
                        hist_match = h
                        break
            pid = req_pid or proj_state.get("last_pipeline_id")
            ci_proj = (hist_match or {}).get("ci_project") or proj_state.get("last_pipeline_ci_project") or None
            raw_ver = str(
                (hist_match or {}).get("version")
                or proj_state.get("last_pipeline_version")
                or proj_state.get("last_detected_ref")
                or ""
            ).strip()
            ver_slug = re.sub(r"[^A-Za-z0-9_.\-]+", "_", raw_ver).strip("_")
            ver_part = f"-{ver_slug}" if ver_slug else ""
            if not pid:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Aucun pipeline enregistré pour ce projet."})
                return
            try:
                if job_id:
                    zip_bytes = sp.download_gitlab_job_artifact_zip(cfg["global"], project, job_id, ci_project_path=ci_proj)
                    filename = f"{slugify_id(project.get('name', proj_id))}{ver_part}-job-{job_id}-artifacts.zip"
                else:
                    zip_bytes, _ = sp.download_gitlab_pipeline_artifacts_bundle(
                        cfg["global"], project, pid, ci_project_path=ci_proj
                    )
                    filename = f"{slugify_id(project.get('name', proj_id))}{ver_part}-pipeline-{pid}-artifacts.zip"
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Content-Length", str(len(zip_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(zip_bytes)
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/projects/") and path.endswith("/branches"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/branches")])
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
            if not project:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                return
            try:
                branches = sp.fetch_gitlab_repo_branches(cfg["global"], project)
                update_project_state_atomic(proj_id, lambda ps: ps.__setitem__("known_git_branches", branches))
                self.send_json(HTTPStatus.OK, {"branches": branches})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "branches": []})
            return

        if path.startswith("/api/projects/") and path.endswith("/artifacts"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/artifacts")])
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
            if not project:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                return
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
                proj_state = state.get("projects", {}).get(proj_id, {})
            pid = proj_state.get("last_pipeline_id")
            ci_proj = proj_state.get("last_pipeline_ci_project") or None
            if not pid:
                self.send_json(HTTPStatus.OK, {"pipeline_id": None, "artifacts": []})
                return
            try:
                items = sp.fetch_gitlab_pipeline_artifacts(cfg["global"], project, pid, ci_project_path=ci_proj)
                self.send_json(HTTPStatus.OK, {"pipeline_id": pid, "artifacts": items})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/projects/") and path.endswith("/pipeline-status"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/pipeline-status")])
            qs = urllib.parse.parse_qs(parsed.query)
            req_pid = (qs.get("pipeline_id", [""])[0] or "").strip() or None
            try:
                self.send_json(HTTPStatus.OK, refresh_project_pipeline_status(proj_id, pipeline_id_override=req_pid))
            except LookupError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint introuvable"})

    def do_PUT(self) -> None:
        if not self.check_auth():
            return
        parsed, path = self._parse_route()

        try:
            body = self.read_json_body()
        except Exception as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"JSON invalide : {exc}"})
            return

        if path == "/api/config/global":
            if not self.require_role("admin"):
                return
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                token_keys = {k for k, _ in MASKED_GLOBAL_TOKENS}
                flag_keys = {f for _, f in MASKED_GLOBAL_TOKENS} | {"has_ze_sftp_password"}
                ze_updates: dict[str, Any] = {}
                for k, v in body.items():
                    if k in flag_keys or k.startswith("clear_"):
                        continue
                    if k == "sonar_servers" and isinstance(v, list):
                        existing_by_id = {s.get("id"): s for s in (cfg["global"].get("sonar_servers") or [])}
                        cleaned_servers: list[dict[str, Any]] = []
                        for srv in v:
                            sid = slugify_id(str(srv.get("id") or srv.get("name") or ""))
                            url = str(srv.get("url") or "").strip().rstrip("/")
                            if not url:
                                continue
                            tok = str(srv.get("token") or "").strip()
                            if not tok and not srv.get("clear_token") and sid in existing_by_id:
                                tok = existing_by_id[sid].get("token", "")
                            cleaned_servers.append({
                                "id": sid,
                                "name": str(srv.get("name") or sid).strip(),
                                "url": url,
                                "token": "" if srv.get("clear_token") else tok,
                                "insecure_tls": bool(srv.get("insecure_tls", False)),
                            })
                        cfg["global"]["sonar_servers"] = cleaned_servers
                        continue
                    if k == "maven_aliases" and isinstance(v, list):
                        cleaned_aliases: list[dict[str, str]] = []
                        seen_names: set[str] = set()
                        for item in v:
                            if not isinstance(item, dict):
                                continue
                            aname = str(item.get("name") or "").strip()
                            if not aname or aname.lower() in seen_names:
                                continue
                            seen_names.add(aname.lower())
                            cleaned_aliases.append({
                                "name": aname,
                                "java_home": str(item.get("java_home") or "").strip(),
                                "mvn_bin": str(item.get("mvn_bin") or "").strip(),
                                "description": str(item.get("description") or "").strip(),
                            })
                        cfg["global"]["maven_aliases"] = cleaned_aliases
                        continue
                    if k in ZE_UI_TO_ENV:
                        env_key = ZE_UI_TO_ENV[k]
                        if k == "ze_sftp_password" and not v:
                            continue
                        ze_updates[env_key] = v
                        continue
                    if k in token_keys and not v:
                        continue
                    cfg["global"][k] = v
                for tok_key, _ in MASKED_GLOBAL_TOKENS:
                    if body.get(f"clear_{tok_key}"):
                        cfg["global"][tok_key] = ""
                if body.get("clear_ze_sftp_password"):
                    ze_updates["ZE_SFTP_PASSWORD"] = ""
                for legacy_k in (*ZE_UI_TO_ENV, "sonar_url_995", "sonar_token_995", "sonar_url_899", "sonar_token_899", "sonar_insecure_tls"):
                    cfg["global"].pop(legacy_k, None)
                if ze_updates:
                    sp.save_ze_env(ze_updates, ZE_ENV_PATH)
                sp.save_config(cfg, CONFIG_PATH)
            synced_ci_vars = sp.sync_sonar_tokens_to_gitlab_ci(cfg["global"], log_path=LOG_PATH)
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
            self.send_json(
                HTTPStatus.OK,
                {
                    "config": mask_config_for_ui(cfg),
                    "state": state.get("projects", {}),
                    "synced_ci_vars": synced_ci_vars,
                },
            )
            return

        if path.startswith("/api/projects/"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/"):])
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                updated = None
                for idx, p in enumerate(cfg["projects"]):
                    if p.get("id") == proj_id:
                        merged = dict(p)
                        for k, v in body.items():
                            if k in ("id", "has_trigger_token", "clear_trigger_token"):
                                continue
                            if k == "gitlab_trigger_token" and not v:
                                continue
                            merged[k] = v
                        if body.get("clear_trigger_token"):
                            merged["gitlab_trigger_token"] = ""
                        cfg["projects"][idx] = merged
                        updated = merged
                        break
                if not updated:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                    return
                sp.save_config(cfg, CONFIG_PATH)
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
            self.send_json(
                HTTPStatus.OK,
                {"config": mask_config_for_ui(cfg), "state": state.get("projects", {})},
            )
            return

        if path.startswith("/api/tokens/"):
            if not self.require_role("admin"):
                return
            tok_id = urllib.parse.unquote(path[len("/api/tokens/"):])
            with TOKENS_LOCK:
                updated = at.update_token(
                    tok_id,
                    enabled=body["enabled"] if "enabled" in body else None,
                    name=body.get("name"),
                    path=TOKENS_PATH,
                )
                items = at.list_tokens(TOKENS_PATH)
            if not updated:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Token API introuvable."})
                return
            self.send_json(HTTPStatus.OK, {"item": updated, "tokens": items})
            return

        if path.startswith("/api/deploy/servers/"):
            if not self.require_role("admin"):
                return
            srv_id = urllib.parse.unquote(path[len("/api/deploy/servers/"):])
            try:
                with DEPLOY_CONFIG_LOCK:
                    dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                    idx = next((i for i, s in enumerate(dcfg["servers"]) if s.get("id") == srv_id), -1)
                    if idx < 0:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Serveur SSH introuvable."})
                        return
                    dcfg["servers"][idx] = dm.sanitize_server_payload(body, existing=dcfg["servers"][idx])
                    dm.save_deploy_config(dcfg, DEPLOY_CONFIG_PATH)
                self.send_json(HTTPStatus.OK, _build_deploy_payload())
            except ValueError as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/deploy/profiles/"):
            if not self.require_role("admin"):
                return
            prof_id = urllib.parse.unquote(path[len("/api/deploy/profiles/"):])
            try:
                with DEPLOY_CONFIG_LOCK:
                    dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                    idx = next((i for i, p in enumerate(dcfg["profiles"]) if p.get("id") == prof_id), -1)
                    if idx < 0:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Profil de deploiement introuvable."})
                        return
                    dcfg["profiles"][idx] = dm.sanitize_profile_payload(body, existing=dcfg["profiles"][idx])
                    dm.save_deploy_config(dcfg, DEPLOY_CONFIG_PATH)
                self.send_json(HTTPStatus.OK, _build_deploy_payload())
            except ValueError as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint introuvable"})

    def do_POST(self) -> None:
        if not self.check_auth():
            return
        parsed, path = self._parse_route()
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            body = self.read_json_body()
        except Exception as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"JSON invalide : {exc}"})
            return

        run_async = bool(body.get("async", False)) or (qs.get("async", ["0"])[0] in ("1", "true"))

        if path == "/api/tokens":
            if not self.require_role("admin"):
                return
            try:
                expires_raw = body.get("expires_days")
                expires_days = int(expires_raw) if expires_raw not in (None, "", 0, "0") else None
                with TOKENS_LOCK:
                    raw_tok, item = at.create_token(
                        name=str(body.get("name") or ""),
                        role=str(body.get("role") or "builder"),
                        expires_days=expires_days,
                        path=TOKENS_PATH,
                    )
                    items = at.list_tokens(TOKENS_PATH)
                self.send_json(HTTPStatus.CREATED, {"token": raw_tok, "item": item, "tokens": items})
            except ValueError as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/deploy/servers":
            if not self.require_role("admin"):
                return
            try:
                with DEPLOY_CONFIG_LOCK:
                    dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                    new_srv = dm.sanitize_server_payload(body)
                    existing_ids = {s.get("id") for s in dcfg["servers"]}
                    base_id = new_srv["id"]
                    n = 2
                    while new_srv["id"] in existing_ids:
                        new_srv["id"] = f"{base_id}-{n}"
                        n += 1
                    dcfg["servers"].append(new_srv)
                    dm.save_deploy_config(dcfg, DEPLOY_CONFIG_PATH)
                self.send_json(HTTPStatus.CREATED, _build_deploy_payload())
            except ValueError as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/deploy/servers/") and path.endswith("/test"):
            if not self.require_role("admin"):
                return
            srv_id = urllib.parse.unquote(path[len("/api/deploy/servers/") : -len("/test")])
            with DEPLOY_CONFIG_LOCK:
                dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                srv = next((s for s in dcfg["servers"] if s.get("id") == srv_id), None)
            if not srv:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Serveur SSH introuvable."})
                return
            res = dm.test_server_ssh(srv)
            with DEPLOY_STATE_LOCK:
                dstate = dm.load_deploy_state(DEPLOY_STATE_PATH)
                dstate.setdefault("server_status", {})[srv_id] = res
                dm.save_deploy_state(dstate, DEPLOY_STATE_PATH)
            self.send_json(HTTPStatus.OK, {"result": res, "server_status": dstate.get("server_status", {})})
            return

        if path == "/api/deploy/profiles":
            if not self.require_role("admin"):
                return
            try:
                with DEPLOY_CONFIG_LOCK:
                    dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                    new_prof = dm.sanitize_profile_payload(body)
                    existing_ids = {p.get("id") for p in dcfg["profiles"]}
                    base_id = new_prof["id"]
                    n = 2
                    while new_prof["id"] in existing_ids:
                        new_prof["id"] = f"{base_id}-{n}"
                        n += 1
                    dcfg["profiles"].append(new_prof)
                    dm.save_deploy_config(dcfg, DEPLOY_CONFIG_PATH)
                self.send_json(HTTPStatus.CREATED, _build_deploy_payload())
            except ValueError as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/deploy/profiles/") and path.endswith("/run"):
            if not self.require_role("admin"):
                return
            prof_id = urllib.parse.unquote(path[len("/api/deploy/profiles/") : -len("/run")])
            with DEPLOY_PROGRESS_LOCK:
                if DEPLOY_PROGRESS.get("running"):
                    self.send_json(
                        HTTPStatus.CONFLICT,
                        {"error": f"Un deploiement est deja en cours ({DEPLOY_PROGRESS.get('profile_name')})."},
                    )
                    return
            with DEPLOY_CONFIG_LOCK:
                dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                profile = next((p for p in dcfg["profiles"] if p.get("id") == prof_id), None)
                server = (
                    next((s for s in dcfg["servers"] if s.get("id") == profile.get("target_server_id")), None)
                    if profile
                    else None
                )
            if not profile:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Profil de deploiement introuvable."})
                return
            if not server:
                self.send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Aucun serveur SSH cible associe a ce profil. Editez le profil pour en choisir un."},
                )
                return
            version = str(body.get("version") or "").strip()
            dry_run = bool(body.get("dry_run", False))
            artifact_override = str(body.get("artifact_override") or "").strip()
            pipeline_id = str(body.get("pipeline_id") or "").strip()
            t = threading.Thread(
                target=_safe_bg,
                args=(lambda: _run_deploy_job(prof_id, version, dry_run, artifact_override, pipeline_id),),
                daemon=True,
            )
            t.start()
            self.send_json(
                HTTPStatus.ACCEPTED,
                {"started": True, "profile_id": prof_id, "dry_run": dry_run, "version": version},
            )
            return

        if path == "/api/projects":
            name = (body.get("name") or "").strip()
            if not name:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Le nom du projet est obligatoire."})
                return

            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                base_id = slugify_id(name)
                existing_ids = {p.get("id") for p in cfg["projects"]}
                proj_id = base_id
                suffix = 2
                while proj_id in existing_ids:
                    proj_id = f"{base_id}-{suffix}"
                    suffix += 1

                sonar_server_ids = [
                    str(x).strip() for x in (body.get("sonar_server_ids") or []) if str(x).strip()
                ]
                if not sonar_server_ids and body.get("sonar_version"):
                    sonar_server_ids = [str(body["sonar_version"]).strip()]
                project = {
                    "id": proj_id,
                    "name": name,
                    "enabled": bool(body.get("enabled", True)),
                    "ze_pattern": (body.get("ze_pattern") or "").strip(),
                    "gitlab_repo_url": (body.get("gitlab_repo_url") or "").strip(),
                    "gitlab_project_path": (body.get("gitlab_project_path") or "").strip(),
                    "gitlab_trigger_token": (body.get("gitlab_trigger_token") or "").strip(),
                    "auto_trigger_ci": bool(body.get("auto_trigger_ci", True)),
                    "default_ref": (body.get("default_ref") or "").strip(),
                    "build_version": (body.get("build_version") or "").strip(),
                    "min_version": (body.get("min_version") or "").strip(),
                    "sonar_server_ids": sonar_server_ids,
                    "sonar_project_key": (body.get("sonar_project_key") or "").strip(),
                    "maven_profiles": (body.get("maven_profiles") or "").strip(),
                    "skip_tests": bool(body.get("skip_tests", False)),
                    "default_maven_alias": (body.get("default_maven_alias") or "").strip(),
                    "maven_version_rules": (body.get("maven_version_rules") or "").strip(),
                    "pom_subdir": (body.get("pom_subdir") or "").strip().strip("/"),
                }
                cfg["projects"].append(project)
                sp.save_config(cfg, CONFIG_PATH)
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
            self.send_json(
                HTTPStatus.CREATED,
                {"config": mask_config_for_ui(cfg), "state": state.get("projects", {})},
            )
            return

        if path == "/api/gitlab/sync-ci-vars":
            if not self.require_role("admin"):
                return
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
            try:
                res = sp.sync_config_to_gitlab_ci(cfg["global"], ze_env_path=ZE_ENV_PATH, log_path=LOG_PATH)
                self.send_json(HTTPStatus.OK, res)
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/detect-sonar-key":
            gitlab_path = (body.get("gitlab_project_path") or "").strip()
            ref = (body.get("ref") or "").strip()
            pom_subdir = (body.get("pom_subdir") or "").strip().strip("/")
            proj_ctx = (body.get("project_name") or gitlab_path or "test-sonar").strip()
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
            sp.append_log(
                LOG_PATH,
                "STEP",
                f"[{proj_ctx}] Detection cle SonarQube depuis GitLab ({gitlab_path}, pom={pom_subdir + '/' if pom_subdir else ''}pom.xml)...",
            )
            try:
                key = sp.detect_sonar_key_from_gitlab(cfg["global"], gitlab_path, ref=ref, pom_subdir=pom_subdir)
                sp.append_log(LOG_PATH, "INFO", f"[{proj_ctx}] Cle SonarQube detectee : {key}")
                self.send_json(HTTPStatus.OK, {"sonar_project_key": key})
            except Exception as exc:
                sp.append_log(LOG_PATH, "ERROR", f"[{proj_ctx}] Echec detection cle SonarQube ({gitlab_path}) : {exc}")
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/sonar/check-project":
            sonar_key = (body.get("sonar_project_key") or "").strip()
            server_ids = body.get("sonar_server_ids") if isinstance(body.get("sonar_server_ids"), list) else []
            proj_ctx = (body.get("project_name") or sonar_key or "test-sonar").strip()
            if not sonar_key:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Cle projet SonarQube requise."})
                return
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
            all_servers = cfg["global"].get("sonar_servers") or []
            if server_ids:
                wanted = {str(x).strip() for x in server_ids if str(x).strip()}
                targets = [s for s in all_servers if s.get("id") in wanted]
            else:
                targets = list(all_servers)
            if not targets:
                sp.append_log(LOG_PATH, "WARN", f"[{proj_ctx}] Test projet Sonar ({sonar_key}) : aucun serveur Sonar configure.")
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Aucun serveur SonarQube configure ou selectionne."})
                return
            sp.append_log(
                LOG_PATH,
                "STEP",
                f"[{proj_ctx}] Test existence projet SonarQube '{sonar_key}' sur {len(targets)} serveur(s)...",
            )
            fallback_ins = bool(cfg["global"].get("gitlab_insecure_tls", False))
            results: list[dict[str, Any]] = []
            for srv in targets:
                res = sp.fetch_sonar_server_analysis(srv, sonar_key, fallback_insecure=fallback_ins)
                results.append(res)
                s_lbl = res.get("server_name") or res.get("server_id") or "Sonar"
                if res.get("error"):
                    sp.append_log(LOG_PATH, "ERROR", f"[{proj_ctx}] Test Sonar [{s_lbl}] erreur : {res['error']}")
                elif res.get("project_exists") is False:
                    sp.append_log(LOG_PATH, "WARN", f"[{proj_ctx}] Test Sonar [{s_lbl}] : projet '{sonar_key}' introuvable (404) — creation proposee.")
                else:
                    ver_info = f"dernier build={res['last_version']}" if res.get("last_version") else "aucune analyse"
                    sp.append_log(LOG_PATH, "INFO", f"[{proj_ctx}] Test Sonar [{s_lbl}] OK : projet '{sonar_key}' existe ({ver_info}).")
            self.send_json(HTTPStatus.OK, {"project_key": sonar_key, "servers": results})
            return

        if path == "/api/sonar/create-project":
            if not self.require_role("admin"):
                return
            sonar_key = (body.get("sonar_project_key") or "").strip()
            project_name = (body.get("project_name") or sonar_key).strip()
            server_ids = body.get("sonar_server_ids") if isinstance(body.get("sonar_server_ids"), list) else []
            if not sonar_key:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Cle projet SonarQube requise."})
                return
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
            all_servers = cfg["global"].get("sonar_servers") or []
            if server_ids:
                wanted = {str(x).strip() for x in server_ids if str(x).strip()}
                targets = [s for s in all_servers if s.get("id") in wanted]
            else:
                targets = list(all_servers)
            if not targets:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Aucun serveur SonarQube cible."})
                return
            sp.append_log(
                LOG_PATH,
                "STEP",
                f"[{project_name}] Creation projet SonarQube '{sonar_key}' sur {', '.join(s.get('id', '') for s in targets)}...",
            )
            fallback_ins = bool(cfg["global"].get("gitlab_insecure_tls", False))
            results = []
            has_err = False
            for srv in targets:
                res = sp.create_sonar_project(srv, sonar_key, project_name, fallback_insecure=fallback_ins)
                results.append(res)
                s_lbl = res.get("server_name") or res.get("server_id") or "Sonar"
                if res.get("ok"):
                    sp.append_log(LOG_PATH, "INFO", f"[{project_name}] Projet '{sonar_key}' cree sur Sonar [{s_lbl}].")
                else:
                    has_err = True
                    sp.append_log(LOG_PATH, "ERROR", f"[{project_name}] Echec creation projet '{sonar_key}' sur Sonar [{s_lbl}] : {res.get('error')}")
            status_code = HTTPStatus.OK if not has_err else HTTPStatus.BAD_REQUEST
            self.send_json(
                status_code,
                {
                    "project_key": sonar_key,
                    "project_name": project_name,
                    "results": results,
                    "error": "; ".join(r.get("error", "") for r in results if not r.get("ok")) if has_err else "",
                },
            )
            return

        if path == "/api/check-all":
            if run_async:
                set_active_task("Vérification Sonar vs ZE", "Démarrage", 5, "Lancement en arrière-plan...", True)
                threading.Thread(target=run_check_all_job, daemon=True).start()
                self.send_json(HTTPStatus.ACCEPTED, {"started": True, "progress": snapshot_progress()})
                return
            self.send_json(HTTPStatus.OK, run_check_all_job())
            return

        if path.startswith("/api/projects/") and path.endswith("/check-versions"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/check-versions")])
            sonar_key_override = (body.get("sonar_project_key") or "").strip() or None
            sonar_version_override = (body.get("sonar_version") or "").strip() or None
            sonar_server_ids_override = body.get("sonar_server_ids")
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
            if not project:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                return

            def _do_check() -> dict[str, Any]:
                set_project_progress(proj_id, "check", "Initialisation", 10, "Interrogation SonarQube...", True)
                vc = sp.check_project_versions(
                    cfg["global"],
                    project,
                    state=None,
                    ze_env_path=ZE_ENV_PATH,
                    sonar_key_override=sonar_key_override,
                    sonar_version_override=sonar_version_override,
                    sonar_server_ids_override=sonar_server_ids_override,
                    progress_cb=lambda step, pct, detail: set_project_progress(proj_id, "check", step, pct, detail, pct < 100),
                )
                state = update_project_state_atomic(proj_id, lambda ps: ps.__setitem__("version_check", vc))
                summary = f"Nouvelle version : {vc['suggested_version']}" if vc.get("has_new_version") else "Vérification terminée"
                set_project_progress(proj_id, "check", "Terminé", 100, summary, False)
                return {"version_check": vc, "state": state.get("projects", {})}

            if run_async:
                set_project_progress(proj_id, "check", "Démarrage", 5, "Vérification lancée...", True)
                threading.Thread(target=_do_check, daemon=True).start()
                self.send_json(HTTPStatus.ACCEPTED, {"started": True, "progress": snapshot_progress()})
                return
            self.send_json(HTTPStatus.OK, _do_check())
            return

        if path == "/api/sync-all":
            force = bool(body.get("force", False))
            if run_async:
                if SYNC_LOCK.locked():
                    self.send_json(HTTPStatus.CONFLICT, {"error": "Une synchronisation est deja en cours."})
                    return
                set_active_task("Synchronisation globale", "Démarrage", 5, "Lancement en arrière-plan...", True)
                threading.Thread(target=lambda: _safe_bg(lambda: run_sync_all_job(force=force)), daemon=True).start()
                self.send_json(HTTPStatus.ACCEPTED, {"started": True, "progress": snapshot_progress()})
                return
            try:
                self.send_json(HTTPStatus.OK, run_sync_all_job(force=force))
            except RuntimeError as exc:
                self.send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            return

        if path.startswith("/api/projects/") and path.endswith("/sync"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/sync")])
            if run_async:
                if SYNC_LOCK.locked():
                    self.send_json(HTTPStatus.CONFLICT, {"error": "Une synchronisation est deja en cours."})
                    return
                set_project_progress(proj_id, "sync", "Démarrage", 5, "Tâche mise en file...", True)
                threading.Thread(target=lambda: _safe_bg(lambda: run_single_sync_job(proj_id, body)), daemon=True).start()
                self.send_json(HTTPStatus.ACCEPTED, {"started": True, "progress": snapshot_progress()})
                return
            try:
                self.send_json(HTTPStatus.OK, run_single_sync_job(proj_id, body))
            except LookupError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except RuntimeError as exc:
                code = HTTPStatus.CONFLICT if "deja en cours" in str(exc) else HTTPStatus.BAD_REQUEST
                self.send_json(code, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/projects/") and path.endswith("/trigger-ci"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/trigger-ci")])
            with CONFIG_LOCK:
                cfg_chk = sp.load_config(CONFIG_PATH)
                proj_chk = next((p for p in cfg_chk["projects"] if p.get("id") == proj_id), None)
            if not proj_chk:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                return

            # Mode batch (plusieurs versions / serveurs selectionnes) -> tri croissant (plus petite version d'abord)
            batch_items = body.get("batch")
            if isinstance(batch_items, list) and batch_items:
                sorted_batch = sorted(
                    batch_items,
                    key=lambda it: (
                        sp.parse_version_key(str(it.get("build_version") or it.get("ref") or "")),
                        str(it.get("ze_dump") or ""),
                    ),
                )
                filtered_batch: list[dict[str, Any]] = []
                skipped_msgs: list[str] = []
                for item in sorted_batch:
                    item_dump = (item.get("ze_dump") or "").strip()
                    item_body = {
                        **body,
                        "batch": None,
                        "push_ze": bool(body.get("push_ze")) and bool(item_dump),
                        "ze_dump": item_dump,
                        "build_version": (item.get("build_version") or "").strip(),
                        "ref": (item.get("ref") or item.get("build_version") or "").strip(),
                        "sonar_server_ids": item.get("sonar_server_ids") or body.get("sonar_server_ids"),
                        "maven_alias": item.get("maven_alias") if item.get("maven_alias") is not None else body.get("maven_alias"),
                        "skip_tests": item.get("skip_tests") if item.get("skip_tests") is not None else body.get("skip_tests"),
                    }
                    g_chk = sp.check_version_already_in_sonar(
                        cfg_chk["global"],
                        proj_chk,
                        target_version=item_body["build_version"] or item_body["ref"],
                        dump_path=item_body["ze_dump"],
                        sonar_key_override=(body.get("sonar_project_key") or "").strip() or None,
                        sonar_server_ids_override=item_body["sonar_server_ids"],
                    )
                    if g_chk["already_analyzed"]:
                        skipped_msgs.append(f"{g_chk['version']} ({', '.join(g_chk['scanned_servers'])})")
                        continue
                    if g_chk["scanned_server_ids"] and g_chk["missing_server_ids"]:
                        item_body["sonar_server_ids"] = g_chk["missing_server_ids"]
                    filtered_batch.append(item_body)

                if not filtered_batch:
                    self.send_json(
                        HTTPStatus.CONFLICT,
                        {"error": f"Toutes les versions sélectionnées sont déjà analysées dans SonarQube : {', '.join(skipped_msgs)}."},
                    )
                    return

                def _run_batch() -> dict[str, Any]:
                    results = []
                    total = len(filtered_batch)
                    for idx, item_b in enumerate(filtered_batch, start=1):
                        v_lbl = item_b.get("build_version") or item_b.get("ze_dump") or f"#{idx}"
                        set_project_progress(
                            proj_id,
                            "build",
                            f"File {idx}/{total}",
                            int((idx - 1) * 100 / total),
                            f"Lancement version {v_lbl} -> {', '.join(item_b.get('sonar_server_ids') or [])}...",
                            True,
                        )
                        results.append(run_trigger_ci_job(proj_id, item_b))
                    return {"batch_results": results, "skipped": skipped_msgs}

                if run_async:
                    set_project_progress(proj_id, "build", "Démarrage", 5, f"Lancement de {len(filtered_batch)} version(s) (ordre croissant)...", True)
                    threading.Thread(target=lambda: _safe_bg(_run_batch), daemon=True).start()
                    self.send_json(
                        HTTPStatus.ACCEPTED,
                        {"started": True, "queued": len(filtered_batch), "skipped": skipped_msgs, "progress": snapshot_progress()},
                    )
                    return
                self.send_json(HTTPStatus.OK, _run_batch())
                return

            # Verification synchrone avant de lancer en arriere-plan (uniquement si l'etape 'sonar' est selectionnee)
            raw_steps_chk = body.get("steps") if isinstance(body.get("steps"), list) else None
            wants_sonar_chk = (raw_steps_chk is None) or ("sonar" in {str(s).strip().lower() for s in raw_steps_chk})
            if wants_sonar_chk:
                ze_dump_chk = (body.get("ze_dump") or "").strip()
                ver_chk = (body.get("build_version") or body.get("ref") or "").strip()
                guard_chk = sp.check_version_already_in_sonar(
                    cfg_chk["global"],
                    proj_chk,
                    target_version=ver_chk,
                    dump_path=ze_dump_chk,
                    sonar_key_override=(body.get("sonar_project_key") or "").strip() or None,
                    sonar_version_override=(body.get("sonar_version") or "").strip() or None,
                    sonar_server_ids_override=body.get("sonar_server_ids"),
                )
                if guard_chk["already_analyzed"]:
                    srv_names = ", ".join(guard_chk["scanned_servers"])
                    self.send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "error": (
                                f"Version {guard_chk['version'] or ver_chk} déjà analysée dans SonarQube "
                                f"({srv_names}, clé {guard_chk['project_key']}) — relance bloquée."
                            )
                        },
                    )
                    return
                if guard_chk["scanned_server_ids"] and guard_chk["missing_server_ids"]:
                    body = {**body, "sonar_server_ids": guard_chk["missing_server_ids"], "sonar_version": ""}
            if run_async:
                set_project_progress(proj_id, "build", "Démarrage", 5, "Lancement du build...", True)
                threading.Thread(target=lambda: _safe_bg(lambda: run_trigger_ci_job(proj_id, body)), daemon=True).start()
                self.send_json(HTTPStatus.ACCEPTED, {"started": True, "progress": snapshot_progress()})
                return
            try:
                self.send_json(HTTPStatus.OK, run_trigger_ci_job(proj_id, body))
            except LookupError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except RuntimeError as exc:
                code = HTTPStatus.CONFLICT if "deja en cours" in str(exc) else HTTPStatus.BAD_REQUEST
                self.send_json(code, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/projects/") and path.endswith("/refresh-sonar"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/refresh-sonar")])
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                project = next((p for p in cfg["projects"] if p.get("id") == proj_id), None)
            if not project:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                return
            proj_name = project.get("name", proj_id)
            sonar_info = sp.fetch_sonar_latest_analysis(cfg["global"], project)
            srv_list = sonar_info.get("servers") or [sonar_info]
            all_sonar_versions: list[str] = []
            for srv in srv_list:
                s_lbl = srv.get("server_name") or srv.get("server_id") or "Sonar"
                if srv.get("error"):
                    sp.append_log(LOG_PATH, "WARN", f"[{proj_name}] Refresh Sonar [{s_lbl}] erreur : {srv['error']}")
                else:
                    sp.append_log(
                        LOG_PATH,
                        "INFO",
                        f"[{proj_name}] Refresh Sonar [{s_lbl}] (cle={srv.get('project_key')}) : "
                        f"{len(srv.get('versions') or [])} version(s), dernier={srv.get('last_version') or 'aucun'}.",
                    )
                for v in srv.get("versions") or []:
                    if v not in all_sonar_versions:
                        all_sonar_versions.append(v)

            def _apply_sonar_refresh(ps: dict[str, Any]) -> None:
                vc = dict(ps.get("version_check") or {})
                vc["sonar"] = sonar_info
                vc["sonar_versions"] = all_sonar_versions
                vc["sonar_refreshed_at"] = sp.utc_now_iso()
                if isinstance(vc.get("sonar_matrix"), list):
                    srv_by_id = {str(s.get("server_id") or ""): s for s in srv_list}
                    for row in vc["sonar_matrix"]:
                        sid = str(row.get("server_id") or "")
                        srv_now = srv_by_id.get(sid)
                        if not srv_now or srv_now.get("error"):
                            continue
                        s_vers = srv_now.get("versions") or []
                        row["last_version"] = srv_now.get("last_version")
                        row["error"] = None
                        still_pending = []
                        analyzed_list = list(row.get("analyzed") or [])
                        for entry in row.get("pending") or []:
                            if sp.version_in_sonar_set(entry.get("version") or "", s_vers, entry.get("path") or ""):
                                entry = {**entry, "status": "analyzed"}
                                analyzed_list.append(entry)
                            else:
                                still_pending.append(entry)
                        row["analyzed"] = analyzed_list
                        row["pending"] = still_pending
                ps["version_check"] = vc

            state = update_project_state_atomic(proj_id, _apply_sonar_refresh)
            self.send_json(
                HTTPStatus.OK,
                {"sonar": sonar_info, "state": state.get("projects", {})},
            )
            return

        if path.startswith("/api/projects/") and path.endswith("/pipeline-status"):
            proj_id = urllib.parse.unquote(path[len("/api/projects/") : -len("/pipeline-status")])
            req_pid = body.get("pipeline_id") if isinstance(body, dict) else None
            try:
                self.send_json(HTTPStatus.OK, refresh_project_pipeline_status(proj_id, pipeline_id_override=req_pid))
            except LookupError as exc:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint introuvable"})

    def do_DELETE(self) -> None:
        if not self.check_auth():
            return
        parsed, path = self._parse_route()
        if path.startswith("/api/projects/") and "/history/" in path:
            if not self.require_role("admin"):
                return
            rest = path[len("/api/projects/"):]
            raw_proj_id, raw_pid = rest.split("/history/", 1)
            proj_id = urllib.parse.unquote(raw_proj_id)
            target_pid = urllib.parse.unquote(raw_pid).strip()
            if not target_pid:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Identifiant de pipeline manquant."})
                return

            def _remove_hist(ps: dict[str, Any]) -> None:
                hist = list(ps.get("pipeline_history") or [])
                new_hist = [h for h in hist if str(h.get("pipeline_id")) != target_pid]
                ps["pipeline_history"] = new_hist
                if str(ps.get("last_pipeline_id") or "") == target_pid:
                    if new_hist:
                        nxt = new_hist[0]
                        ps["last_pipeline_id"] = nxt.get("pipeline_id")
                        ps["last_pipeline_url"] = nxt.get("web_url", "")
                        ps["last_pipeline_status"] = nxt.get("status", "unknown")
                        ps["last_pipeline_version"] = nxt.get("version", "")
                        ps["last_pipeline_steps"] = nxt.get("steps", [])
                        ps["last_pipeline_at"] = nxt.get("created_at", "")
                        ps["last_pipeline_updated_at"] = nxt.get("updated_at", "")
                        ps["last_pipeline_ci_project"] = nxt.get("ci_project", "")
                        ps["last_pipeline_mode"] = nxt.get("mode", "full")
                        ps["last_pipeline_error"] = nxt.get("error", "")
                    else:
                        for k in (
                            "last_pipeline_id",
                            "last_pipeline_url",
                            "last_pipeline_status",
                            "last_pipeline_version",
                            "last_pipeline_steps",
                            "last_pipeline_at",
                            "last_pipeline_updated_at",
                            "last_pipeline_ci_project",
                            "last_pipeline_mode",
                            "last_pipeline_error",
                        ):
                            ps.pop(k, None)

            state = update_project_state_atomic(proj_id, _remove_hist)
            self.send_json(
                HTTPStatus.OK,
                {"deleted": target_pid, "state": state.get("projects", {})},
            )
            return

        if path.startswith("/api/projects/"):
            if not self.require_role("admin"):
                return
            proj_id = urllib.parse.unquote(path[len("/api/projects/"):])
            with CONFIG_LOCK:
                cfg = sp.load_config(CONFIG_PATH)
                before = len(cfg["projects"])
                cfg["projects"] = [p for p in cfg["projects"] if p.get("id") != proj_id]
                if len(cfg["projects"]) == before:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "Projet introuvable"})
                    return
                sp.save_config(cfg, CONFIG_PATH)
            with STATE_LOCK:
                state = sp.load_state(STATE_PATH)
            self.send_json(
                HTTPStatus.OK,
                {"config": mask_config_for_ui(cfg), "state": state.get("projects", {})},
            )
            return

        if path.startswith("/api/tokens/"):
            if not self.require_role("admin"):
                return
            tok_id = urllib.parse.unquote(path[len("/api/tokens/"):])
            with TOKENS_LOCK:
                deleted = at.delete_token(tok_id, TOKENS_PATH)
                items = at.list_tokens(TOKENS_PATH)
            if not deleted:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Token API introuvable."})
                return
            self.send_json(HTTPStatus.OK, {"deleted": tok_id, "tokens": items})
            return

        if path.startswith("/api/deploy/servers/"):
            if not self.require_role("admin"):
                return
            srv_id = urllib.parse.unquote(path[len("/api/deploy/servers/"):])
            with DEPLOY_CONFIG_LOCK:
                dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                before = len(dcfg["servers"])
                dcfg["servers"] = [s for s in dcfg["servers"] if s.get("id") != srv_id]
                if len(dcfg["servers"]) == before:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "Serveur SSH introuvable."})
                    return
                dm.save_deploy_config(dcfg, DEPLOY_CONFIG_PATH)
            self.send_json(HTTPStatus.OK, _build_deploy_payload())
            return

        if path.startswith("/api/deploy/profiles/"):
            if not self.require_role("admin"):
                return
            prof_id = urllib.parse.unquote(path[len("/api/deploy/profiles/"):])
            with DEPLOY_CONFIG_LOCK:
                dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
                before = len(dcfg["profiles"])
                dcfg["profiles"] = [p for p in dcfg["profiles"] if p.get("id") != prof_id]
                if len(dcfg["profiles"]) == before:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "Profil de deploiement introuvable."})
                    return
                dm.save_deploy_config(dcfg, DEPLOY_CONFIG_PATH)
            self.send_json(HTTPStatus.OK, _build_deploy_payload())
            return

        if path.startswith("/api/deploy/history/"):
            if not self.require_role("admin"):
                return
            entry_id = urllib.parse.unquote(path[len("/api/deploy/history/"):])
            with DEPLOY_STATE_LOCK:
                deleted, dstate = dm.delete_deploy_history_entry(entry_id, DEPLOY_STATE_PATH)
            if not deleted:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Entree d'historique introuvable."})
                return
            self.send_json(HTTPStatus.OK, {"deleted": entry_id, "history": dstate.get("history", [])})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint introuvable"})


def _resolve_deploy_ci_vars(project_id: str, body: dict[str, Any] | None = None) -> dict[str, str]:
    with DEPLOY_CONFIG_LOCK:
        dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
    profiles = dcfg.get("profiles") or []
    profile_id_override = str((body or {}).get("deploy_profile_id") or "").strip()
    profile = None
    if profile_id_override:
        profile = next((p for p in profiles if p.get("id") == profile_id_override), None)
    if not profile:
        profile = next(
            (p for p in profiles if p.get("project_id") == project_id and p.get("enabled", True)),
            None,
        )
    if not profile:
        raise RuntimeError(
            "Aucun profil de deploiement actif trouve pour ce projet. "
            "Configurez-le dans l'onglet 'Config Déploiement'."
        )
    server = next(
        (s for s in (dcfg.get("servers") or []) if s.get("id") == profile.get("target_server_id")),
        None,
    )
    if not server:
        raise RuntimeError(
            f"Le profil '{profile.get('name')}' n'a pas de serveur SSH cible valide."
        )
    vars_out: dict[str, str] = {
        "RUN_DEPLOY": "true",
        "DEPLOY_MODE": str(profile.get("build_mode") or "standard_maven"),
        "DEPLOY_ARTIFACT_PATTERN": str(profile.get("artifact_pattern") or "*/target/*.zip"),
        "DEPLOY_RELANG_CMD": str(profile.get("relang_command") or ""),
        "DEPLOY_RELANG_WORKDIR": str(profile.get("relang_workdir") or ""),
        "DEPLOY_RELANG_OUTPUT": str(profile.get("relang_output_pattern") or ""),
        "DEPLOY_TARGET_HOST": str(server.get("host") or ""),
        "DEPLOY_TARGET_PORT": str(server.get("port") or 22),
        "DEPLOY_TARGET_USER": str(server.get("user") or ""),
        "DEPLOY_TARGET_BIN_DIR": str(profile.get("remote_bin_dir") or ""),
        "DEPLOY_TARGET_TMP_DIR": str(profile.get("remote_tmp_dir") or "/tmp/tma-deploy"),
        "DEPLOY_UNZIP_SUBDIR": str(profile.get("unzip_subdir") or ""),
        "DEPLOY_STRIP_TOP_DIR": "true" if profile.get("strip_top_dir") else "false",
        "DEPLOY_BACKUP": "true" if profile.get("backup_before_deploy", True) else "false",
        "DEPLOY_CLEAN": "true" if profile.get("clean_before_unzip") else "false",
        "DEPLOY_POST_CMD": str(profile.get("post_deploy_cmd") or ""),
        "DEPLOY_DRY_RUN": "true" if (body or {}).get("deploy_dry_run") else "false",
    }
    if server.get("auth_mode") == "password" and server.get("ssh_password"):
        vars_out["DEPLOY_TARGET_PASSWORD"] = str(server.get("ssh_password"))
    return vars_out


def build_openapi_spec(server_url: str = "") -> dict[str, Any]:
    """Construit la specification OpenAPI 3.0.3 (compatible Open WebUI External Tool Server)."""
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "TMA Sync & GitLab CI API",
            "version": "1.2.0",
            "description": (
                "API REST de pilotage des projets TMA, builds Maven/Sonar/GitLab CI, "
                "rapports de diff et deploiements SSH. Authentification par token Bearer "
                "selon le role : 'builder' (builds, sync, ajout/modif projets) ou 'admin' "
                "(config globale, deploiement, suppression, gestion des tokens)."
            ),
        },
        "servers": [{"url": server_url}] if server_url else [],
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Token API cree dans Parametres globaux > Tokens API & Roles (tma_bld_... ou tma_adm_...).",
                }
            }
        },
        "security": [{"BearerAuth": []}],
        "paths": {
            "/api/auth/me": {
                "get": {
                    "operationId": "getCurrentAuth",
                    "summary": "Retourne le role et le type d'authentification courants",
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/config": {
                "get": {
                    "operationId": "getProjectsAndStatus",
                    "summary": "Liste tous les projets configures, leur etat Sonar/GitLab et la progression courante",
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/progress": {
                "get": {
                    "operationId": "getProgressAndLogs",
                    "summary": "Retourne l'avancement en direct et les 100 dernieres lignes de logs",
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/logs": {
                "get": {
                    "operationId": "getLogs",
                    "summary": "Retourne les dernieres lignes de logs du serveur",
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/processes": {
                "get": {
                    "operationId": "getRunningProcesses",
                    "summary": "Liste les taches internes et processus en cours",
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/projects": {
                "post": {
                    "operationId": "createProject",
                    "summary": "[builder] Ajouter un nouveau projet TMA",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {
                                        "name": {"type": "string"},
                                        "ze_pattern": {"type": "string"},
                                        "gitlab_repo_url": {"type": "string"},
                                        "gitlab_project_path": {"type": "string"},
                                        "enabled": {"type": "boolean"},
                                        "auto_trigger_ci": {"type": "boolean"},
                                        "maven_profiles": {"type": "string"},
                                        "pom_subdir": {"type": "string"},
                                        "sonar_project_key": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Projet cree"}},
                }
            },
            "/api/projects/{project_id}": {
                "put": {
                    "operationId": "updateProject",
                    "summary": "[builder] Modifier un projet existant",
                    "parameters": [{"name": "project_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}},
                    "responses": {"200": {"description": "Projet mis a jour"}},
                },
                "delete": {
                    "operationId": "deleteProject",
                    "summary": "[admin] Supprimer un projet",
                    "parameters": [{"name": "project_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Projet supprime"}, "403": {"description": "Role admin requis"}},
                },
            },
            "/api/projects/{project_id}/branches": {
                "get": {
                    "operationId": "listProjectBranches",
                    "summary": "Lister les branches GitLab d'un projet",
                    "parameters": [{"name": "project_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/projects/{project_id}/check-versions": {
                "post": {
                    "operationId": "checkProjectVersions",
                    "summary": "[builder] Comparer les versions SonarQube vs Zone d'echange pour un projet",
                    "parameters": [{"name": "project_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/projects/{project_id}/trigger-ci": {
                "post": {
                    "operationId": "triggerProjectPipeline",
                    "summary": "[builder] Declencher un build / pipeline GitLab CI pour un projet",
                    "parameters": [{"name": "project_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "build_version": {"type": "string", "description": "Version ou nom de branche a builder"},
                                        "ref": {"type": "string", "description": "Tag ou branche Git exact"},
                                        "steps": {
                                            "type": "array",
                                            "items": {"type": "string"},
                                            "description": "Etapes: import, build, jacoco, sonar, diff, ai_audit, deps, sonar_report, mantis, summary, deploy",
                                        },
                                        "push_ze": {"type": "boolean"},
                                        "skip_tests": {"type": "boolean"},
                                        "previous_version": {"type": "string"},
                                        "deploy_dry_run": {"type": "boolean"},
                                        "async": {"type": "boolean"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "Pipeline lance"}, "202": {"description": "Pipeline lance en asynchrone"}},
                }
            },
            "/api/projects/{project_id}/pipeline-status": {
                "get": {
                    "operationId": "getProjectPipelineStatus",
                    "summary": "Recuperer le statut du dernier pipeline GitLab CI d'un projet",
                    "parameters": [{"name": "project_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/check-all": {
                "post": {
                    "operationId": "checkAllVersions",
                    "summary": "[builder] Verifier Sonar vs ZE pour tous les projets",
                    "responses": {"200": {"description": "OK"}, "202": {"description": "Lance"}},
                }
            },
            "/api/sync-all": {
                "post": {
                    "operationId": "syncAllProjects",
                    "summary": "[builder] Lancer la synchronisation globale des projets actives",
                    "responses": {"200": {"description": "OK"}, "202": {"description": "Lance"}},
                }
            },
            "/api/config/global": {
                "put": {
                    "operationId": "updateGlobalConfig",
                    "summary": "[admin] Modifier les parametres globaux",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}},
                    "responses": {"200": {"description": "OK"}, "403": {"description": "Role admin requis"}},
                }
            },
            "/api/deploy/config": {
                "get": {
                    "operationId": "getDeployConfig",
                    "summary": "Lire les profils de deploiement, serveurs SSH (mots de passe masques) et historique",
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/api/deploy/profiles/{profile_id}/run": {
                "post": {
                    "operationId": "runDeployProfile",
                    "summary": "[admin] Executer ou simuler (dry_run) un profil de deploiement SSH",
                    "parameters": [{"name": "profile_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "version": {"type": "string"},
                                        "dry_run": {"type": "boolean"},
                                        "artifact_override": {"type": "string"},
                                        "pipeline_id": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"202": {"description": "Deploiement lance"}, "403": {"description": "Role admin requis"}},
                }
            },
        },
    }


def snapshot_deploy_progress() -> dict[str, Any]:
    with DEPLOY_PROGRESS_LOCK:
        snap = dict(DEPLOY_PROGRESS)
        snap["logs"] = list(DEPLOY_PROGRESS.get("logs") or [])
        return snap


def _build_deploy_payload() -> dict[str, Any]:
    with DEPLOY_CONFIG_LOCK:
        dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
    with DEPLOY_STATE_LOCK:
        dstate = dm.load_deploy_state(DEPLOY_STATE_PATH)
    with CONFIG_LOCK:
        pcfg = sp.load_config(CONFIG_PATH)
    with STATE_LOCK:
        pstate = sp.load_state(STATE_PATH)
    proj_refs = []
    for p in pcfg.get("projects") or []:
        ps = (pstate.get("projects") or {}).get(p.get("id"), {})
        proj_refs.append({
            "id": p.get("id", ""),
            "name": p.get("name", ""),
            "last_version": ps.get("last_pipeline_version") or ps.get("last_version") or p.get("build_version") or "",
            "last_pipeline_id": ps.get("last_pipeline_id") or "",
            "last_pipeline_status": ps.get("last_pipeline_status") or "",
        })
    return {
        "config": dm.mask_deploy_config_for_ui(dcfg),
        "state": dstate,
        "progress": snapshot_deploy_progress(),
        "projects": proj_refs,
    }


def _run_deploy_job(
    profile_id: str,
    version: str,
    dry_run: bool,
    artifact_override: str,
    pipeline_id: str,
) -> None:
    with DEPLOY_CONFIG_LOCK:
        dcfg = dm.load_deploy_config(DEPLOY_CONFIG_PATH)
    profile = next((p for p in dcfg["profiles"] if p.get("id") == profile_id), None)
    if not profile:
        return
    server = next((s for s in dcfg["servers"] if s.get("id") == profile.get("target_server_id")), None)
    if not server:
        return
    with CONFIG_LOCK:
        pcfg = sp.load_config(CONFIG_PATH)
    linked_project = None
    if profile.get("project_id"):
        linked_project = next((p for p in pcfg.get("projects") or [] if p.get("id") == profile.get("project_id")), None)

    started_at = dm.utc_now_iso()
    with DEPLOY_PROGRESS_LOCK:
        DEPLOY_PROGRESS.update({
            "running": True,
            "profile_id": profile["id"],
            "profile_name": profile["name"],
            "server_name": server["name"],
            "version": version,
            "dry_run": dry_run,
            "step": "prepare",
            "percent": 2,
            "detail": "Initialisation du deploiement...",
            "started_at": started_at,
            "finished_at": "",
            "status": "running",
            "logs": [],
        })

    def _cb(step: str, pct: int, detail: str) -> None:
        with DEPLOY_PROGRESS_LOCK:
            DEPLOY_PROGRESS["step"] = step
            DEPLOY_PROGRESS["percent"] = pct
            DEPLOY_PROGRESS["detail"] = detail
            ts = datetime.now().strftime("%H:%M:%S")
            DEPLOY_PROGRESS["logs"].append(f"[{ts}] {detail}")
            if len(DEPLOY_PROGRESS["logs"]) > 200:
                del DEPLOY_PROGRESS["logs"][:-200]

    sp.append_log(
        LOG_PATH,
        "INFO",
        f"[deploy:{profile['id']}] Demarrage {'dry-run' if dry_run else 'deploiement'} "
        f"v='{version or 'N/A'}' -> {server['user']}@{server['host']}",
    )

    result = dm.execute_deployment(
        profile=profile,
        server=server,
        version=version,
        global_cfg=pcfg.get("global", {}),
        linked_project=linked_project,
        sp_module=sp,
        dry_run=dry_run,
        artifact_override=artifact_override,
        pipeline_id=pipeline_id,
        progress_cb=_cb,
    )

    with DEPLOY_STATE_LOCK:
        dm.append_deploy_history(result, DEPLOY_STATE_PATH)

    with DEPLOY_PROGRESS_LOCK:
        DEPLOY_PROGRESS.update({
            "running": False,
            "step": "done" if result["status"] in ("success", "dry_run") else "error",
            "percent": 100,
            "detail": result["error"] if result["status"] == "failed" else (
                "Simulation terminee avec succes." if result["status"] == "dry_run" else f"Deploye dans {result['remote_bin_dir']}"
            ),
            "finished_at": result["finished_at"],
            "status": result["status"],
            "logs": result["logs"][-200:],
        })

    sp.append_log(
        LOG_PATH,
        "INFO" if result["status"] in ("success", "dry_run") else "ERROR",
        f"[deploy:{profile['id']}] Termine ({result['status']}) en {result['duration_sec']}s"
        + (f" — {result['error']}" if result.get("error") else ""),
    )


def _safe_bg(fn: Any) -> None:
    try:
        fn()
    except Exception:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Interface web de configuration TMA -> GitLab CI.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--config", default=str(sp.DEFAULT_CONFIG_PATH))
    parser.add_argument("--ze-env", default=str(sp.DEFAULT_ZE_ENV_PATH))
    parser.add_argument("--state", default=str(sp.DEFAULT_STATE_PATH))
    parser.add_argument("--log", default=str(sp.DEFAULT_LOG_PATH))
    parser.add_argument("--auth-user", default=os.environ.get("WEB_AUTH_USER", ""))
    parser.add_argument("--auth-password", default=os.environ.get("WEB_AUTH_PASS", ""))
    parser.add_argument("--base-path", default=os.environ.get("WEB_BASE_PATH", ""), help="Prefixe URL optionnel (ex: /tma-sync)")
    args = parser.parse_args()

    global CONFIG_PATH, ZE_ENV_PATH, STATE_PATH, LOG_PATH, AUTH_USER, AUTH_PASSWORD, BASE_PATH
    CONFIG_PATH = Path(args.config)
    ZE_ENV_PATH = Path(args.ze_env)
    STATE_PATH = Path(args.state)
    LOG_PATH = Path(args.log)
    AUTH_USER = args.auth_user
    AUTH_PASSWORD = args.auth_password
    raw_bp = (args.base_path or "").strip().rstrip("/")
    BASE_PATH = ("/" + raw_bp.lstrip("/")) if raw_bp else ""

    stop_event = threading.Event()
    sched_thread = threading.Thread(target=scheduler_loop, args=(stop_event,), daemon=True)
    sched_thread.start()

    # Diagnostic de demarrage : verifie le chargement effectif des fichiers de config et tokens
    try:
        startup_cfg = sp.load_config(CONFIG_PATH)
        g_cfg = startup_cfg.get("global", {})
        ze_cfg = sp.load_ze_env(ZE_ENV_PATH)
        sonar_summary = ", ".join(
            f"{s.get('id')}(token={'oui' if s.get('token') else 'non'})"
            for s in (g_cfg.get("sonar_servers") or [])
        ) or "aucun"
        sp.append_log(
            LOG_PATH,
            "INFO",
            f"Demarrage tma-sync | config={CONFIG_PATH} (existe={CONFIG_PATH.exists()}, projets={len(startup_cfg.get('projects') or [])}) "
            f"| gitlab_url={g_cfg.get('gitlab_url') or '-'} | gitlab_token={'oui' if g_cfg.get('gitlab_api_token') else 'NON'} "
            f"| ci_builder={g_cfg.get('gitlab_ci_project_path') or '-'} | push_mode={g_cfg.get('push_mode')} "
            f"| sonar=[{sonar_summary}] | ze_env={ZE_ENV_PATH} (host={ze_cfg.get('ZE_SFTP_HOST') or '-'}, pass={'oui' if ze_cfg.get('ZE_SFTP_PASSWORD') else 'non'})",
        )
    except Exception as exc:
        sp.append_log(LOG_PATH, "ERROR", f"Erreur chargement config au demarrage ({CONFIG_PATH}) : {exc}")

    server = ThreadingHTTPServer((args.host, args.port), AppHandler)
    print(f"Interface web disponible sur http://{args.host}:{args.port}{BASE_PATH or '/'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
