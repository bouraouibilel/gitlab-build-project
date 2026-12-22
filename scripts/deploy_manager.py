#!/usr/bin/env python3
"""
Gestionnaire de deploiement multi-serveurs (SSH / SCP) pour TMA Sync.
Supporte deux workflows :
  - standard_maven : recuperation de l'artifact Maven (.zip) -> transfert SSH/SCP
                     -> decompression dans le repertoire bin cible.
  - maven_relang   : meme flux avec une etape supplementaire de build via `relang`
                     avant le transfert et la decompression.

Zero dependance externe (bibliotheque standard Python 3 + ssh/scp/sshpass systeme).
"""

from __future__ import annotations

import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DEPLOY_CONFIG_PATH = ROOT_DIR / "config" / "deploy.json"
DEFAULT_DEPLOY_STATE_PATH = ROOT_DIR / "state" / "deploy-state.json"
MAX_HISTORY_ENTRIES = 100
MAX_LOG_LINES_PER_RUN = 400

ProgressCallback = Callable[[str, int, str], None]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify_id(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", (name or "").strip().lower()).strip("-")
    return s or f"item-{uuid.uuid4().hex[:6]}"


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _save_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_path.replace(path)


def default_deploy_config() -> dict[str, Any]:
    return {"servers": [], "profiles": []}


def load_deploy_config(path: Path = DEFAULT_DEPLOY_CONFIG_PATH) -> dict[str, Any]:
    data = _load_json(path, {})
    if not isinstance(data, dict):
        return default_deploy_config()
    servers = data.get("servers")
    profiles = data.get("profiles")
    return {
        "servers": servers if isinstance(servers, list) else [],
        "profiles": profiles if isinstance(profiles, list) else [],
    }


def save_deploy_config(cfg: dict[str, Any], path: Path = DEFAULT_DEPLOY_CONFIG_PATH) -> None:
    payload = {
        "servers": cfg.get("servers") if isinstance(cfg.get("servers"), list) else [],
        "profiles": cfg.get("profiles") if isinstance(cfg.get("profiles"), list) else [],
    }
    _save_json_atomic(path, payload)


def mask_deploy_config_for_ui(cfg: dict[str, Any]) -> dict[str, Any]:
    servers = []
    for srv in cfg.get("servers") or []:
        sc = dict(srv)
        sc["has_password"] = bool(sc.get("ssh_password"))
        sc["ssh_password"] = ""
        servers.append(sc)
    profiles = [dict(p) for p in (cfg.get("profiles") or [])]
    return {"servers": servers, "profiles": profiles}


def load_deploy_state(path: Path = DEFAULT_DEPLOY_STATE_PATH) -> dict[str, Any]:
    data = _load_json(path, {})
    if not isinstance(data, dict):
        return {"history": [], "server_status": {}}
    history = data.get("history")
    server_status = data.get("server_status")
    return {
        "history": history if isinstance(history, list) else [],
        "server_status": server_status if isinstance(server_status, dict) else {},
    }


def save_deploy_state(state: dict[str, Any], path: Path = DEFAULT_DEPLOY_STATE_PATH) -> None:
    _save_json_atomic(path, state)


def append_deploy_history(
    entry: dict[str, Any],
    path: Path = DEFAULT_DEPLOY_STATE_PATH,
) -> dict[str, Any]:
    state = load_deploy_state(path)
    history = list(state.get("history") or [])
    history.insert(0, entry)
    state["history"] = history[:MAX_HISTORY_ENTRIES]
    save_deploy_state(state, path)
    return state


def delete_deploy_history_entry(
    entry_id: str,
    path: Path = DEFAULT_DEPLOY_STATE_PATH,
) -> tuple[bool, dict[str, Any]]:
    state = load_deploy_state(path)
    before = list(state.get("history") or [])
    after = [h for h in before if str(h.get("id")) != entry_id]
    deleted = len(after) != len(before)
    state["history"] = after
    if deleted:
        save_deploy_state(state, path)
    return deleted, state


def sanitize_server_payload(raw: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
    name = str(raw.get("name") or (existing or {}).get("name") or "").strip()
    host = str(raw.get("host") or (existing or {}).get("host") or "").strip()
    user = str(raw.get("user") or (existing or {}).get("user") or "").strip()
    if not name or not host or not user:
        raise ValueError("Les champs 'name', 'host' et 'user' sont requis pour un serveur SSH.")
    srv_id = (existing or {}).get("id") or slugify_id(str(raw.get("id") or name))
    port_raw = raw.get("port", (existing or {}).get("port", 22))
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        port = 22
    if port < 1 or port > 65535:
        raise ValueError("Le port SSH doit etre compris entre 1 et 65535.")

    auth_mode = str(raw.get("auth_mode") or (existing or {}).get("auth_mode") or "key").strip()
    if auth_mode not in ("key", "password", "agent"):
        auth_mode = "key"

    ssh_key_path = str(
        raw.get("ssh_key_path")
        if "ssh_key_path" in raw
        else (existing or {}).get("ssh_key_path", "")
    ).strip()

    ssh_password = str((existing or {}).get("ssh_password") or "")
    if raw.get("clear_password"):
        ssh_password = ""
    elif raw.get("ssh_password"):
        ssh_password = str(raw.get("ssh_password"))

    return {
        "id": srv_id,
        "name": name,
        "host": host,
        "port": port,
        "user": user,
        "auth_mode": auth_mode,
        "ssh_key_path": ssh_key_path,
        "ssh_password": ssh_password,
        "description": str(
            raw.get("description")
            if "description" in raw
            else (existing or {}).get("description", "")
        ).strip(),
    }


def sanitize_profile_payload(raw: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
    name = str(raw.get("name") or (existing or {}).get("name") or "").strip()
    if not name:
        raise ValueError("Le champ 'name' est requis pour un profil de deploiement.")
    prof_id = (existing or {}).get("id") or slugify_id(str(raw.get("id") or name))

    build_mode = str(raw.get("build_mode") or (existing or {}).get("build_mode") or "standard_maven").strip()
    if build_mode not in ("standard_maven", "maven_relang"):
        build_mode = "standard_maven"

    artifact_source = str(
        raw.get("artifact_source") or (existing or {}).get("artifact_source") or "build_server"
    ).strip()
    if artifact_source not in ("build_server", "local_path", "gitlab_artifact"):
        artifact_source = "build_server"

    relang_enabled = bool(build_mode == "maven_relang" or raw.get("relang_enabled", False))
    if build_mode == "standard_maven" and "build_mode" in raw and not raw.get("relang_enabled"):
        relang_enabled = False
    if build_mode == "maven_relang":
        relang_enabled = True

    def _str(key: str, default: str = "") -> str:
        val = raw.get(key) if key in raw else (existing or {}).get(key, default)
        return str(val or "").strip()

    def _bool(key: str, default: bool = False) -> bool:
        val = raw.get(key) if key in raw else (existing or {}).get(key, default)
        return bool(val)

    return {
        "id": prof_id,
        "name": name,
        "enabled": _bool("enabled", True),
        "project_id": _str("project_id", ""),
        "build_mode": build_mode,
        "artifact_source": artifact_source,
        "artifact_pattern": _str(
            "artifact_pattern", "/opt/gitdata/tma-synch/{app}/{app}-{version}/*/target/*.zip"
        ),
        "relang_enabled": relang_enabled,
        "relang_command": _str("relang_command", ""),
        "relang_workdir": _str("relang_workdir", "{build_dir}"),
        "relang_output_pattern": _str("relang_output_pattern", "{output_dir}/*.zip"),
        "target_server_id": _str("target_server_id", ""),
        "remote_bin_dir": _str("remote_bin_dir", "/opt/apps/{app}/bin"),
        "remote_tmp_dir": _str("remote_tmp_dir", "/tmp/tma-deploy"),
        "backup_before_deploy": _bool("backup_before_deploy", True),
        "clean_before_unzip": _bool("clean_before_unzip", False),
        "strip_top_dir": _bool("strip_top_dir", False),
        "unzip_subdir": _str("unzip_subdir", ""),
        "post_deploy_cmd": _str("post_deploy_cmd", ""),
    }


def expand_template(text: str, ctx: dict[str, str]) -> str:
    if not text:
        return ""
    result = text
    for key, val in ctx.items():
        result = result.replace("{" + key + "}", val)
    return result


def _build_ssh_invocation(server: dict[str, Any], is_scp: bool = False) -> tuple[list[str], dict[str, str]]:
    user = str(server.get("user") or "").strip()
    host = str(server.get("host") or "").strip()
    port = str(server.get("port") or 22).strip()
    auth_mode = str(server.get("auth_mode") or "key").strip()
    raw_key = str(server.get("ssh_key_path") or "").strip()
    password = str(server.get("ssh_password") or "")

    if not user or not host:
        raise RuntimeError("Serveur SSH incomplet : 'user' et 'host' sont obligatoires.")

    env = os.environ.copy()
    prefix: list[str] = []
    common_opts = [
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=15",
    ]

    if auth_mode == "password":
        if not password:
            raise RuntimeError(f"Mot de passe SSH manquant pour le serveur '{server.get('name') or host}'.")
        if not shutil.which("sshpass"):
            raise RuntimeError("L'utilitaire 'sshpass' est requis pour l'authentification SSH par mot de passe.")
        prefix = ["sshpass", "-e"]
        env["SSHPASS"] = password
        common_opts.extend(["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"])
    else:
        common_opts.append("-o")
        common_opts.append("BatchMode=yes")
        if auth_mode == "key" and raw_key:
            common_opts = ["-i", os.path.expanduser(raw_key), *common_opts]

    if is_scp:
        cmd = [*prefix, "scp", "-P", port, *common_opts]
    else:
        cmd = [*prefix, "ssh", "-p", port, *common_opts, f"{user}@{host}"]
    return cmd, env


def run_ssh_command(
    server: dict[str, Any],
    remote_cmd: str,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    base_cmd, env = _build_ssh_invocation(server, is_scp=False)
    return subprocess.run(
        [*base_cmd, remote_cmd],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def run_scp_upload(
    server: dict[str, Any],
    local_file: Path,
    remote_path: str,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    base_cmd, env = _build_ssh_invocation(server, is_scp=True)
    target = f"{server['user']}@{server['host']}:{remote_path}"
    return subprocess.run(
        [*base_cmd, str(local_file), target],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def run_scp_download(
    server: dict[str, Any],
    remote_path: str,
    local_file: Path,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    base_cmd, env = _build_ssh_invocation(server, is_scp=True)
    source = f"{server['user']}@{server['host']}:{remote_path}"
    return subprocess.run(
        [*base_cmd, source, str(local_file)],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _server_from_global_build_cfg(global_cfg: dict[str, Any]) -> dict[str, Any] | None:
    user = str(global_cfg.get("remote_user") or "").strip()
    host = str(global_cfg.get("remote_host") or "").strip()
    if not user or not host:
        return None
    return {
        "id": "__build_server__",
        "name": f"Serveur de build ({host})",
        "host": host,
        "port": int(global_cfg.get("remote_port") or 22),
        "user": user,
        "auth_mode": "key" if (global_cfg.get("ssh_key_path") or "").strip() else "agent",
        "ssh_key_path": str(global_cfg.get("ssh_key_path") or "").strip(),
        "ssh_password": "",
    }


def test_server_ssh(server: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    checked_at = utc_now_iso()
    probe = "echo SSH_OK && uname -srm && (command -v unzip >/dev/null 2>&1 && echo UNZIP_OK || echo UNZIP_MISSING)"
    try:
        proc = run_ssh_command(server, probe, timeout=20)
        duration_ms = int((time.monotonic() - started) * 1000)
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        ok = proc.returncode == 0 and "SSH_OK" in out
        has_unzip = "UNZIP_OK" in out
        lines = [ln.strip() for ln in out.splitlines() if ln.strip() not in ("SSH_OK", "UNZIP_OK", "UNZIP_MISSING")]
        os_info = lines[0] if lines else ""
        return {
            "ok": ok,
            "checked_at": checked_at,
            "duration_ms": duration_ms,
            "os_info": os_info,
            "has_unzip": has_unzip,
            "message": (
                f"Connexion SSH OK ({os_info or 'Linux'})" + ("" if has_unzip else " — unzip manquant")
                if ok
                else (err or out or f"Echec SSH (code {proc.returncode})")
            ),
        }
    except Exception as exc:
        return {
            "ok": False,
            "checked_at": checked_at,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "os_info": "",
            "has_unzip": False,
            "message": str(exc),
        }


def execute_deployment(
    profile: dict[str, Any],
    server: dict[str, Any],
    version: str,
    global_cfg: dict[str, Any],
    linked_project: dict[str, Any] | None = None,
    sp_module: Any | None = None,
    dry_run: bool = False,
    artifact_override: str = "",
    pipeline_id: str = "",
    progress_cb: ProgressCallback | None = None,
) -> dict[str, Any]:
    run_id = uuid.uuid4().hex[:12]
    started_at = utc_now_iso()
    t0 = time.monotonic()
    logs: list[str] = []

    def log(msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        logs.append(line)
        if len(logs) > MAX_LOG_LINES_PER_RUN:
            del logs[: len(logs) - MAX_LOG_LINES_PER_RUN]

    def emit(step: str, percent: int, detail: str) -> None:
        log(detail)
        if progress_cb:
            progress_cb(step, percent, detail)

    app_name = (
        str((linked_project or {}).get("name") or "").strip()
        or str(profile.get("project_id") or "").strip()
        or str(profile.get("name") or "").strip()
    )
    safe_ver = re.sub(r"[/\s]+", "_", version.strip())
    build_root = str(global_cfg.get("build_work_root") or "/opt/gitdata/tma-synch").rstrip("/")
    build_dir = f"{build_root}/{app_name}/{app_name}-{safe_ver}" if app_name and safe_ver else build_root

    ts_compact = datetime.now().strftime("%Y%m%d_%H%M%S")
    remote_tmp_root = str(profile.get("remote_tmp_dir") or "/tmp/tma-deploy").rstrip("/")
    staging_name = f"{slugify_id(profile['id'])}-{safe_ver or 'latest'}-{ts_compact}"
    local_tmp_dir = Path(tempfile.mkdtemp(prefix="tma-deploy-"))
    relang_out_dir = f"/tmp/tma-relang-{staging_name}"

    ctx = {
        "app": app_name,
        "version": version.strip(),
        "safe_version": safe_ver,
        "build_dir": build_dir,
        "work_dir": str(local_tmp_dir),
        "output_dir": relang_out_dir,
        "remote_bin_dir": "",
        "remote_tmp_dir": remote_tmp_root,
        "artifact_path": "",
        "artifact_dir": "",
    }
    ctx["remote_bin_dir"] = expand_template(str(profile.get("remote_bin_dir") or "/opt/apps/{app}/bin"), ctx)

    build_mode = str(profile.get("build_mode") or "standard_maven")
    relang_enabled = bool(profile.get("relang_enabled") or build_mode == "maven_relang")
    artifact_source = str(profile.get("artifact_source") or "build_server")
    artifact_pattern = expand_template(
        str(artifact_override or profile.get("artifact_pattern") or ""), ctx
    )

    status = "failed"
    error_msg = ""
    resolved_artifact = ""

    try:
        mode_label = "Maven + relang" if relang_enabled else "Maven Standard"
        emit(
            "prepare",
            5,
            f"Demarrage {'SIMULATION (dry-run)' if dry_run else 'DEPLOIEMENT'} — "
            f"profil='{profile['name']}', mode={mode_label}, version='{version or 'N/A'}', "
            f"cible={server['user']}@{server['host']}:{server['port']}:{ctx['remote_bin_dir']}",
        )

        # ------------------------------------------------------------------
        # Etape 1 : Localisation / Recuperation de l'artifact (.zip)
        # ------------------------------------------------------------------
        build_server = _server_from_global_build_cfg(global_cfg) if artifact_source == "build_server" else None
        local_artifact_path: Path | None = None
        remote_source_artifact: str = ""

        if dry_run:
            emit(
                "locate",
                25,
                f"[DRY-RUN] Source artifact={artifact_source} | motif='{artifact_pattern or '(pipeline GitLab)'}'",
            )
            resolved_artifact = artifact_pattern or f"gitlab-pipeline-{pipeline_id or 'latest'}.zip"
            ctx["artifact_path"] = resolved_artifact
            ctx["artifact_dir"] = os.path.dirname(resolved_artifact)
        elif artifact_source == "gitlab_artifact":
            if not sp_module or not linked_project:
                raise RuntimeError(
                    "Un projet GitLab lie est requis pour la source 'gitlab_artifact'."
                )
            pid = str(pipeline_id or "").strip()
            if not pid:
                raise RuntimeError("L'ID de pipeline GitLab est requis pour telecharger les artifacts.")
            emit("locate", 20, f"Telechargement des artifacts du pipeline GitLab #{pid}...")
            zip_bytes, file_count = sp_module.download_gitlab_pipeline_artifacts_bundle(
                global_cfg, linked_project, pid
            )
            local_artifact_path = local_tmp_dir / f"{slugify_id(app_name)}-{safe_ver or pid}.zip"
            local_artifact_path.write_bytes(zip_bytes)
            resolved_artifact = str(local_artifact_path)
            ctx["artifact_path"] = resolved_artifact
            ctx["artifact_dir"] = str(local_artifact_path.parent)
            emit("locate", 35, f"Artifact GitLab telecharge ({file_count} fichiers, {len(zip_bytes)} octets).")
        elif artifact_source == "local_path" or (artifact_source == "build_server" and not build_server):
            if not artifact_pattern:
                raise RuntimeError("Le motif/chemin d'artifact est vide.")
            emit("locate", 20, f"Recherche locale de l'artifact : {artifact_pattern}")
            matches = sorted(glob.glob(artifact_pattern, recursive=True))
            if not matches:
                raise RuntimeError(f"Aucun artifact local trouve pour le motif : {artifact_pattern}")
            local_artifact_path = Path(matches[-1])
            resolved_artifact = str(local_artifact_path)
            ctx["artifact_path"] = resolved_artifact
            ctx["artifact_dir"] = str(local_artifact_path.parent)
            emit("locate", 35, f"Artifact local selectionne : {resolved_artifact}")
        else:
            assert build_server is not None
            if not artifact_pattern:
                raise RuntimeError("Le motif/chemin d'artifact sur le serveur de build est vide.")
            emit("locate", 20, f"Recherche sur le serveur de build ({build_server['host']}) : {artifact_pattern}")
            # Expand glob safely on build server (not quoting glob chars)
            find_cmd = f"ls -1t {artifact_pattern} 2>/dev/null | head -n 1"
            proc = run_ssh_command(build_server, find_cmd, timeout=30)
            found = (proc.stdout or "").strip().splitlines()
            if proc.returncode != 0 or not found or not found[0].strip():
                raise RuntimeError(
                    f"Aucun artifact trouve sur {build_server['host']} pour : {artifact_pattern}"
                    + (f" ({proc.stderr.strip()})" if proc.stderr.strip() else "")
                )
            remote_source_artifact = found[0].strip()
            resolved_artifact = remote_source_artifact
            ctx["artifact_path"] = remote_source_artifact
            ctx["artifact_dir"] = os.path.dirname(remote_source_artifact)
            emit("locate", 35, f"Artifact distant trouve : {remote_source_artifact}")

        # ------------------------------------------------------------------
        # Etape 2 (optionnelle) : Etape supplementaire relang
        # ------------------------------------------------------------------
        if relang_enabled:
            relang_cmd_tpl = str(profile.get("relang_command") or "").strip()
            if not relang_cmd_tpl:
                raise RuntimeError("Le mode 'Maven + relang' est actif mais la commande relang est vide.")
            relang_cmd = expand_template(relang_cmd_tpl, ctx)
            relang_wd = expand_template(str(profile.get("relang_workdir") or ""), ctx)
            relang_out_pat = expand_template(str(profile.get("relang_output_pattern") or ""), ctx)

            if dry_run:
                emit(
                    "relang",
                    50,
                    f"[DRY-RUN] Etape relang : cwd='{relang_wd or '(defaut)'}' | cmd='{relang_cmd}'"
                    + (f" | sortie='{relang_out_pat}'" if relang_out_pat else ""),
                )
            elif build_server and remote_source_artifact:
                emit("relang", 45, f"Execution relang sur {build_server['host']} : {relang_cmd}")
                full_cmd = f"mkdir -p {shlex.quote(relang_out_dir)} && "
                if relang_wd:
                    full_cmd += f"cd {shlex.quote(relang_wd)} && "
                full_cmd += relang_cmd
                proc = run_ssh_command(build_server, full_cmd, timeout=600)
                if proc.stdout.strip():
                    for ln in proc.stdout.strip().splitlines()[-30:]:
                        log(f"[relang] {ln}")
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"Echec de l'etape relang (code {proc.returncode}) : {(proc.stderr or proc.stdout).strip()[:400]}"
                    )
                if relang_out_pat:
                    find_out = run_ssh_command(
                        build_server, f"ls -1t {relang_out_pat} 2>/dev/null | head -n 1", timeout=30
                    )
                    out_matches = (find_out.stdout or "").strip().splitlines()
                    if out_matches and out_matches[0].strip():
                        remote_source_artifact = out_matches[0].strip()
                        resolved_artifact = remote_source_artifact
                        ctx["artifact_path"] = remote_source_artifact
                        ctx["artifact_dir"] = os.path.dirname(remote_source_artifact)
                        emit("relang", 60, f"Artifact relang genere : {remote_source_artifact}")
                    else:
                        emit("relang", 60, f"Etape relang terminee (aucun nouveau fichier pour '{relang_out_pat}', artifact initial conserve).")
                else:
                    emit("relang", 60, "Etape relang terminee avec succes.")
            else:
                emit("relang", 45, f"Execution relang locale : {relang_cmd}")
                os.makedirs(relang_out_dir, exist_ok=True)
                cwd = relang_wd if relang_wd and os.path.isdir(relang_wd) else str(local_tmp_dir)
                proc = subprocess.run(
                    relang_cmd, shell=True, cwd=cwd, capture_output=True, text=True, timeout=600
                )
                if proc.stdout.strip():
                    for ln in proc.stdout.strip().splitlines()[-30:]:
                        log(f"[relang] {ln}")
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"Echec de l'etape relang (code {proc.returncode}) : {(proc.stderr or proc.stdout).strip()[:400]}"
                    )
                if relang_out_pat:
                    matches = sorted(glob.glob(relang_out_pat, recursive=True))
                    if matches:
                        local_artifact_path = Path(matches[-1])
                        resolved_artifact = str(local_artifact_path)
                        ctx["artifact_path"] = resolved_artifact
                        ctx["artifact_dir"] = str(local_artifact_path.parent)
                        emit("relang", 60, f"Artifact relang genere : {resolved_artifact}")
                    else:
                        emit("relang", 60, f"Etape relang terminee (aucun nouveau fichier pour '{relang_out_pat}', artifact initial conserve).")
                else:
                    emit("relang", 60, "Etape relang terminee avec succes.")

        # ------------------------------------------------------------------
        # Etape 3 : Transfert SCP vers le serveur cible
        # ------------------------------------------------------------------
        remote_zip_path = f"{remote_tmp_root}/{staging_name}.zip"
        remote_extract_dir = f"{remote_tmp_root}/extract-{staging_name}"
        backup_file = f"{remote_tmp_root}/backup-{slugify_id(profile['id'])}-{ts_compact}.tar.gz"
        post_cmd = expand_template(str(profile.get("post_deploy_cmd") or "").strip(), ctx)

        if dry_run:
            emit(
                "transfer",
                70,
                f"[DRY-RUN] Transfert SCP : '{resolved_artifact}' -> {server['user']}@{server['host']}:{remote_zip_path}",
            )
        else:
            # Si l'artifact est sur un serveur de build distant, on le rapatrie temporairement puis on le pousse via SCP
            if build_server and remote_source_artifact and not local_artifact_path:
                emit("transfer", 62, f"Rapatriement temporaire depuis {build_server['host']}...")
                local_artifact_path = local_tmp_dir / Path(remote_source_artifact).name
                dl = run_scp_download(build_server, remote_source_artifact, local_artifact_path)
                if dl.returncode != 0:
                    raise RuntimeError(f"Echec SCP download depuis serveur de build : {(dl.stderr or dl.stdout).strip()}")

            assert local_artifact_path is not None and local_artifact_path.exists()
            emit("transfer", 68, f"Creation du repertoire temporaire {remote_tmp_root} sur {server['host']}...")
            mk = run_ssh_command(server, f"mkdir -p {shlex.quote(remote_tmp_root)}", timeout=30)
            if mk.returncode != 0:
                raise RuntimeError(f"Echec mkdir {remote_tmp_root} : {(mk.stderr or mk.stdout).strip()}")

            size_mb = local_artifact_path.stat().st_size / (1024 * 1024)
            emit(
                "transfer",
                72,
                f"Upload SCP ({size_mb:.2f} Mo) vers {server['user']}@{server['host']}:{remote_zip_path}...",
            )
            up = run_scp_upload(server, local_artifact_path, remote_zip_path)
            if up.returncode != 0:
                raise RuntimeError(f"Echec upload SCP vers {server['host']} : {(up.stderr or up.stdout).strip()}")
            emit("transfer", 80, "Transfert SCP termine.")

        # ------------------------------------------------------------------
        # Etape 4 : Sauvegarde, Decompression & Copie dans le repertoire bin
        # ------------------------------------------------------------------
        remote_bin = ctx["remote_bin_dir"]
        unzip_subdir = str(profile.get("unzip_subdir") or "").strip().strip("/")
        strip_top = bool(profile.get("strip_top_dir", False))
        do_backup = bool(profile.get("backup_before_deploy", True))
        do_clean = bool(profile.get("clean_before_unzip", False))

        script_lines = [
            "set -euo pipefail",
            f"mkdir -p {shlex.quote(remote_bin)} {shlex.quote(remote_extract_dir)}",
        ]
        if do_backup:
            script_lines.append(
                f"if [ -d {shlex.quote(remote_bin)} ] && [ \"$(ls -A {shlex.quote(remote_bin)} 2>/dev/null)\" ]; then "
                f"tar -czf {shlex.quote(backup_file)} -C {shlex.quote(remote_bin)} . && echo BACKUP_OK:{shlex.quote(backup_file)}; "
                f"fi"
            )
        script_lines.append(f"unzip -oq {shlex.quote(remote_zip_path)} -d {shlex.quote(remote_extract_dir)}")

        src_expr = shlex.quote(remote_extract_dir)
        if unzip_subdir:
            src_expr = shlex.quote(f"{remote_extract_dir}/{unzip_subdir}")
        script_lines.append(f"SRC_DIR={src_expr}")
        script_lines.append('[ -d "$SRC_DIR" ] || { echo "Repertoire introuvable dans le ZIP: $SRC_DIR" >&2; exit 1; }')

        if strip_top:
            script_lines.append(
                'TOP_ENTRIES="$(ls -A "$SRC_DIR")"; '
                'TOP_COUNT="$(printf "%s\\n" "$TOP_ENTRIES" | sed "/^$/d" | wc -l)"; '
                'if [ "$TOP_COUNT" -eq 1 ] && [ -d "$SRC_DIR/$TOP_ENTRIES" ]; then SRC_DIR="$SRC_DIR/$TOP_ENTRIES"; fi'
            )

        if do_clean:
            script_lines.append(f"rm -rf {shlex.quote(remote_bin)}/*")

        script_lines.append(f'cp -a "$SRC_DIR"/. {shlex.quote(remote_bin)}/')
        script_lines.append(f"rm -rf {shlex.quote(remote_extract_dir)} {shlex.quote(remote_zip_path)}")
        if post_cmd:
            script_lines.append(post_cmd)
        script_lines.append("echo DEPLOY_UNZIP_OK")
        remote_script = "\n".join(script_lines)

        if dry_run:
            emit(
                "unzip",
                90,
                f"[DRY-RUN] Backup={do_backup} | Clean={do_clean} | StripTop={strip_top} | "
                f"Subdir='{unzip_subdir}' | Cible='{remote_bin}'"
                + (f" | PostCmd='{post_cmd}'" if post_cmd else ""),
            )
            emit("done", 100, "Simulation (dry-run) terminee avec succes.")
            status = "dry_run"
        else:
            emit("unzip", 86, f"Decompression et copie vers {remote_bin} sur {server['host']}...")
            dep = run_ssh_command(server, remote_script, timeout=300)
            if dep.stdout.strip():
                for ln in dep.stdout.strip().splitlines()[-30:]:
                    log(f"[remote] {ln}")
            if dep.returncode != 0:
                raise RuntimeError(
                    f"Echec decompression/copie sur {server['host']} : {(dep.stderr or dep.stdout).strip()[:500]}"
                )
            emit("done", 100, f"Deploiement termine avec succes dans {remote_bin}.")
            status = "success"

    except Exception as exc:
        error_msg = str(exc)
        emit("error", 100, f"ERREUR : {error_msg}")
        status = "failed"
    finally:
        shutil.rmtree(local_tmp_dir, ignore_errors=True)
        # Nettoyage local si relang a tourne en local
        if not dry_run and relang_enabled and os.path.isdir(relang_out_dir):
            shutil.rmtree(relang_out_dir, ignore_errors=True)

    finished_at = utc_now_iso()
    duration_sec = round(time.monotonic() - t0, 1)
    return {
        "id": run_id,
        "profile_id": profile["id"],
        "profile_name": profile["name"],
        "project_id": profile.get("project_id") or "",
        "server_id": server["id"],
        "server_name": server["name"],
        "server_host": server["host"],
        "remote_bin_dir": ctx["remote_bin_dir"],
        "version": version.strip(),
        "build_mode": build_mode,
        "relang_enabled": relang_enabled,
        "artifact_source": artifact_source,
        "resolved_artifact": resolved_artifact,
        "dry_run": dry_run,
        "status": status,
        "error": error_msg,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_sec": duration_sec,
        "logs": logs,
    }
