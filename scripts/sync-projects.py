#!/usr/bin/env python3
"""
Moteur de synchronisation multi-projets (Zone d'echange / dumpze.sh -> GitLab -> CI Build+Sonar).
Inclut :
  - Comparaison SonarQube vs arborescence ZE (avec cache SFTP par cycle)
  - Detection optionnelle de sonar_project_key depuis pom.xml sur GitLab
  - Override de sonar_project_key par projet ou par lancement
  - Callback d'avancement etape par etape pour l'interface web
  - Ecritures atomiques multi-thread safe

Dependances : bibliotheque standard Python 3 uniquement.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import io
import json
import os
import posixpath
import re
import shlex
import shutil
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT_DIR / "config" / "projects.json"
DEFAULT_ZE_ENV_PATH = ROOT_DIR / "config" / "ze.env"
DEFAULT_STATE_PATH = ROOT_DIR / "state" / "projects-state.json"
DEFAULT_LOG_PATH = ROOT_DIR / "logs" / "sync-projects.log"

ZE_ENV_DEFAULTS = {
    "ZE_SFTP_HOST": "",
    "ZE_SFTP_PORT": "822",
    "ZE_SFTP_USER": "",
    "ZE_SFTP_PASSWORD": "",
    "ZE_SSH_KEY_PATH": "",
    "ZE_LIST_PATTERN": "/TMA/*/*/LIVRAISONS/*_dump/*.zip",
}

ProgressCallback = Callable[[str, int, str], None]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def append_log(log_path: Path, level: str, message: str) -> str:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{level}] {message}"
    with log_path.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    print(line, flush=True)
    return line


def load_json_file(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return default
    return json.loads(raw)


def save_json_file(path: Path, data: Any) -> None:
    """
    Ecriture atomique avec fichier temporaire unique (thread-safe).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        tmp_path.replace(path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


DEFAULT_SONAR_SERVERS = [
    {
        "id": "sonar-1",
        "name": "SonarQube 1",
        "url": "",
        "token": "",
        "insecure_tls": False,
    },
]


def default_config() -> dict[str, Any]:
    return {
        "global": {
            "source_mode": "dumpze",  # "dumpze" | "remote_dumpze" | "local"
            "dumpze_script": "scripts/ze/dumpze.sh",
            "ze_exclude_keywords": "provisoire,prov",
            "min_version": "",
            "local_watch_dir": "/data/livraisons",
            "push_mode": "gitlab_ci",  # "gitlab_ci" | "local_git" | "remote_ssh"
            "remote_user": "",
            "remote_host": "",
            "remote_port": 22,
            "ssh_key_path": "",
            "remote_incoming_dir": "/opt/gitdata/tma-import/incoming",
            "remote_import_script": "/opt/gitdata/tma-import/import-tma-zip.sh",
            "build_work_root": "/opt/gitdata/tma-synch",
            "gitlab_url": "",
            "gitlab_api_token": "",
            "gitlab_ssh_base": "",
            "gitlab_ci_project_path": "",
            "gitlab_ci_ref": "main",
            "gitlab_insecure_tls": False,
            "sonar_servers": [dict(s) for s in DEFAULT_SONAR_SERVERS],
            "sync_interval_minutes": 15,
            "auto_scheduler_enabled": False,
        },
        "projects": [],
    }


def load_config(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    base = default_config()
    loaded = load_json_file(config_path, {})
    if isinstance(loaded, dict):
        loaded_global = dict(loaded.get("global", {}))
        base["global"].update(loaded_global)
        base["projects"] = loaded.get("projects", [])
    return base


def save_config(config: dict[str, Any], config_path: Path = DEFAULT_CONFIG_PATH) -> None:
    save_json_file(config_path, config)


def load_state(state_path: Path = DEFAULT_STATE_PATH) -> dict[str, Any]:
    data = load_json_file(state_path, {"projects": {}})
    if "projects" not in data or not isinstance(data["projects"], dict):
        data = {"projects": {}}
    return data


def save_state(state: dict[str, Any], state_path: Path = DEFAULT_STATE_PATH) -> None:
    save_json_file(state_path, state)


def resolve_bash_executable() -> str:
    if os.name == "nt":
        candidates = [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files (x86)\Git\bin\bash.exe",
        ]
        for c in candidates:
            if Path(c).exists():
                return c
    found = shutil.which("bash") or shutil.which("sh")
    return found or "sh"


def resolve_script_path(path_str: str) -> Path:
    p = Path(path_str)
    if not p.is_absolute():
        p = ROOT_DIR / p
    return p


def parse_version_key(version_str: str) -> tuple[int, ...]:
    if not version_str:
        return ()
    nums = re.findall(r"\d+", version_str)
    return tuple(int(n) for n in nums)


def compare_versions(v1: str, v2: str) -> int:
    k1 = parse_version_key(v1)
    k2 = parse_version_key(v2)
    if k1 and k2:
        max_len = max(len(k1), len(k2))
        p1 = k1 + (0,) * (max_len - len(k1))
        p2 = k2 + (0,) * (max_len - len(k2))
        if p1 > p2:
            return 1
        if p1 < p2:
            return -1
        return 0
    if v1 > v2:
        return 1
    if v1 < v2:
        return -1
    return 0


def extract_date_from_ze_path(ze_path: str) -> str:
    """
    Extrait une date YYYY-MM-DD depuis un chemin ZE contenant YYYYMMDD (ex: 20261210_APP_20272.0.0_dump.zip).
    """
    norm = (ze_path or "").replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    for seg in reversed(parts):
        m = re.search(r"(?<!\d)(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?!\d)", seg)
        if m:
            return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    return ""


def extract_version_from_ze_path(ze_path: str) -> str:
    norm = ze_path.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]

    candidates: list[str] = []
    for seg in reversed(parts):
        clean_seg = re.sub(r"\.zip$", "", seg, flags=re.IGNORECASE)
        clean_seg = re.sub(r"_dump$", "", clean_seg, flags=re.IGNORECASE)
        m = re.search(r"v?(\d+(?:[._]\d+){1,4})", clean_seg, flags=re.IGNORECASE)
        if m:
            candidates.append(m.group(1).replace("_", "."))

    if candidates:
        return candidates[0]

    for seg in reversed(parts):
        m = re.fullmatch(r"v?(\d{3,})", seg, flags=re.IGNORECASE)
        if m:
            return m.group(1)

    return ""


def is_excluded_ze_path(
    ze_path: str,
    exclude_keywords: str | list[str] | None = "provisoire,prov",
) -> bool:
    """
    Retourne True si le chemin ZE contient un mot-cle d'exclusion (ex: provisoire, prov)
    delimite par des separateurs non-alphanumeriques (evite les faux positifs comme 'approvisionnement').
    """
    if exclude_keywords is None:
        raw_list = ["provisoire", "prov"]
    elif isinstance(exclude_keywords, str):
        raw_list = [k.strip().lower() for k in exclude_keywords.split(",") if k.strip()]
    else:
        raw_list = [str(k).strip().lower() for k in exclude_keywords if str(k).strip()]
    if not raw_list:
        return False

    norm = ze_path.replace("\\", "/").lower()
    for kw in raw_list:
        escaped = re.escape(kw)
        # Supporte le pluriel simple (ex: provisoire / provisoires)
        pat = rf"(?<![a-z0-9]){escaped}s?(?![a-z0-9])"
        if re.search(pat, norm):
            return True
    return False


def normalize_version_tag(version_str: str) -> str:
    v = (version_str or "").strip()
    v = re.sub(r"[-_]?snapshot$", "", v, flags=re.IGNORECASE)
    if v.lower().startswith("v") and len(v) > 1 and v[1].isdigit():
        v = v[1:]
    return v.lower()


def version_in_sonar_set(
    version: str,
    sonar_versions: list[str] | set[str],
    dump_path: str = "",
) -> bool:
    """
    Verifie si une version ZE (ou un segment de son chemin) correspond a un tag/version deja scanne dans SonarQube.
    Gere les equivalences courantes (ex: '2027.1' == '2027.1.0', '20272.0.0' == '20272.0.0-SNAPSHOT', 'v2027.1' == '2027.1')
    sans faux positifs (ex: '2027.1' ne matche pas '2027.1.2' ni '2027.10').
    """
    if not sonar_versions:
        return False

    raw_sonar = [(sv or "").strip() for sv in sonar_versions if (sv or "").strip()]
    norm_sonar = {normalize_version_tag(sv) for sv in raw_sonar}
    norm_sonar.discard("")
    if not norm_sonar:
        return False

    norm_ver = normalize_version_tag(version)
    if norm_ver and norm_ver in norm_sonar:
        return True

    ver_key = parse_version_key(version)
    if ver_key:
        for sv in raw_sonar:
            sv_key = parse_version_key(sv)
            if sv_key and compare_versions(version, sv) == 0:
                return True

    if dump_path:
        norm_path = dump_path.replace("\\", "/").lower()
        for sv in norm_sonar:
            escaped = re.escape(sv)
            if re.search(rf"(?<![0-9.]){escaped}(?![0-9.])", norm_path):
                return True

    return False


def parse_dumpze_list_output(stdout: str) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("sftp>"):
            line = line[5:].strip()
        if line.startswith("ls "):
            continue
        for token in line.split():
            if token.lower().endswith(".zip") and ("/" in token or "\\" in token):
                norm = token.replace("\\", "/")
                if norm not in seen:
                    seen.add(norm)
                    paths.append(norm)
    return sorted(paths)


def load_ze_env(ze_env_path: Path = DEFAULT_ZE_ENV_PATH) -> dict[str, str]:
    result = dict(ZE_ENV_DEFAULTS)
    if not ze_env_path.exists():
        return result
    for raw_line in ze_env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            val = val[1:-1]
            val = val.replace('\\"', '"')
        if key:
            result[key] = val
    return result


def save_ze_env(values: dict[str, Any], ze_env_path: Path = DEFAULT_ZE_ENV_PATH) -> None:
    ze_env_path.parent.mkdir(parents=True, exist_ok=True)
    current = load_ze_env(ze_env_path)
    for k, v in values.items():
        if v is not None:
            current[k] = str(v)

    lines = [
        "# Configuration SFTP Zone d'Echange (non versionne — modele : config/ze.example.env)",
    ]
    ordered_keys = list(ZE_ENV_DEFAULTS.keys()) + [k for k in current if k not in ZE_ENV_DEFAULTS]
    for k in ordered_keys:
        v = str(current.get(k, "")).replace("\r", "").replace("\n", "")
        if any(ch in v for ch in (" ", "\t", "#", "$", '"')):
            escaped = v.replace('"', '\\"')
            lines.append(f'{k}="{escaped}"')
        else:
            lines.append(f"{k}={v}")

    fd, tmp_name = tempfile.mkstemp(prefix=ze_env_path.name + ".", suffix=".tmp", dir=str(ze_env_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        tmp_path.replace(ze_env_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def build_dumpze_env(ze_env_path: Path = DEFAULT_ZE_ENV_PATH) -> dict[str, str]:
    env = os.environ.copy()
    env["ZE_CONFIG_FILE"] = str(ze_env_path)
    return env


def _build_remote_ssh_opts(global_cfg: dict[str, Any]) -> tuple[str, str, str, list[str]]:
    user = (global_cfg.get("remote_user") or "").strip()
    host = (global_cfg.get("remote_host") or "").strip()
    if not user or not host:
        raise RuntimeError("remote_user et remote_host doivent etre configures dans les parametres globaux.")
    port = str(global_cfg.get("remote_port") or 22).strip()
    raw_key = (global_cfg.get("ssh_key_path") or "").strip()
    ssh_opts = [
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    if raw_key:
        ssh_opts = ["-i", os.path.expanduser(raw_key), *ssh_opts]
    return user, host, port, ssh_opts


def _run_remote_dumpze(
    global_cfg: dict[str, Any],
    ze_env_path: Path = DEFAULT_ZE_ENV_PATH,
    dump_arg: str | None = None,
    remote_workdir: str | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    script_path = resolve_script_path(global_cfg.get("dumpze_script", "scripts/ze/dumpze.sh"))
    if not script_path.exists():
        raise RuntimeError(f"Script dumpze.sh introuvable : {script_path}")

    script_body = script_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    ze_vars = load_ze_env(ze_env_path)
    user, host, port, ssh_opts = _build_remote_ssh_opts(global_cfg)

    header_lines = ["export ZE_CONFIG_FILE=/dev/null"]
    for key, val in ze_vars.items():
        if val:
            header_lines.append(f"export {key}={shlex.quote(str(val))}")
    if remote_workdir:
        qdir = shlex.quote(remote_workdir)
        header_lines.append(f"mkdir -p {qdir} && cd {qdir}")
    if dump_arg is not None:
        header_lines.append(f"set -- {shlex.quote(dump_arg)}")
    else:
        header_lines.append("set --")

    payload = "\n".join(header_lines) + "\n" + script_body
    cmd = ["ssh", "-p", port, *ssh_opts, f"{user}@{host}", "bash", "-s"]
    return subprocess.run(
        cmd,
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def list_ze_dumps(
    global_cfg: dict[str, Any],
    pattern: str | None = None,
    ze_env_path: Path = DEFAULT_ZE_ENV_PATH,
    all_dumps_cache: list[str] | None = None,
) -> list[str]:
    if all_dumps_cache is not None:
        all_zips = all_dumps_cache
    else:
        mode = global_cfg.get("source_mode", "dumpze")
        if mode == "local":
            watch_dir = Path(os.path.expanduser(global_cfg.get("local_watch_dir", "")))
            if not watch_dir.exists():
                raise RuntimeError(f"Repertoire local inaccessible : {watch_dir}")
            all_zips = sorted(
                str(p.as_posix()) for p in watch_dir.rglob("*.zip") if p.is_file()
            )
        elif mode == "remote_dumpze":
            proc = _run_remote_dumpze(global_cfg, ze_env_path=ze_env_path, dump_arg=None, timeout=120)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Echec dumpze.sh distant via SSH (code {proc.returncode}) : "
                    f"{proc.stderr.strip() or proc.stdout.strip()}"
                )
            all_zips = parse_dumpze_list_output(proc.stdout)
        else:
            script_path = resolve_script_path(global_cfg.get("dumpze_script", "scripts/ze/dumpze.sh"))
            if not script_path.exists():
                raise RuntimeError(f"Script dumpze.sh introuvable : {script_path}")
            bash_exe = resolve_bash_executable()
            proc = subprocess.run(
                [bash_exe, str(script_path)],
                cwd=str(ROOT_DIR),
                env=build_dumpze_env(ze_env_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Echec dumpze.sh (code {proc.returncode}) : {proc.stderr.strip() or proc.stdout.strip()}"
                )
            all_zips = parse_dumpze_list_output(proc.stdout)

    exclude_kw = global_cfg.get("ze_exclude_keywords", "provisoire,prov")
    filtered_zips = [p for p in all_zips if not is_excluded_ze_path(p, exclude_kw)]

    if pattern:
        norm_pat = pattern.strip().replace("\\", "/")
        return [
            p for p in filtered_zips
            if fnmatch.fnmatch(p, norm_pat) or fnmatch.fnmatch(posixpath.basename(p), norm_pat)
        ]
    return filtered_zips


def download_ze_dump(
    global_cfg: dict[str, Any],
    remote_or_local_path: str,
    dest_dir: Path,
    ze_env_path: Path = DEFAULT_ZE_ENV_PATH,
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    mode = global_cfg.get("source_mode", "dumpze")
    if mode == "local":
        src = Path(remote_or_local_path)
        if not src.exists():
            raise RuntimeError(f"Fichier introuvable : {src}")
        target = dest_dir / src.name
        shutil.copy2(src, target)
        return target

    if mode == "remote_dumpze":
        user, host, port, ssh_opts = _build_remote_ssh_opts(global_cfg)
        mktemp_res = subprocess.run(
            ["ssh", "-p", port, *ssh_opts, f"{user}@{host}", "mktemp -d /tmp/tma_ze_XXXXXX"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if mktemp_res.returncode != 0 or not mktemp_res.stdout.strip():
            raise RuntimeError(
                f"Creation dossier temporaire SSH echouee : {mktemp_res.stderr.strip() or mktemp_res.stdout.strip()}"
            )
        remote_tmp = mktemp_res.stdout.strip().splitlines()[-1].strip()
        try:
            proc = _run_remote_dumpze(
                global_cfg,
                ze_env_path=ze_env_path,
                dump_arg=remote_or_local_path,
                remote_workdir=remote_tmp,
                timeout=300,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Echec telechargement dumpze.sh distant (code {proc.returncode}) : "
                    f"{proc.stderr.strip() or proc.stdout.strip()}"
                )
            expected_name = posixpath.basename(remote_or_local_path)
            remote_file = f"{remote_tmp}/{expected_name}"
            local_target = dest_dir / expected_name
            scp_res = subprocess.run(
                ["scp", "-P", port, *ssh_opts, f"{user}@{host}:{remote_file}", str(local_target)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
            )
            if scp_res.returncode != 0:
                raise RuntimeError(
                    f"SCP recuperation dump echoue : {scp_res.stderr.strip() or scp_res.stdout.strip()}"
                )
            if local_target.exists():
                return local_target
            raise RuntimeError(f"Aucun fichier .zip rapatrie dans {dest_dir}")
        finally:
            subprocess.run(
                ["ssh", "-p", port, *ssh_opts, f"{user}@{host}", f"rm -rf {shlex.quote(remote_tmp)}"],
                capture_output=True,
                text=True,
                timeout=30,
            )

    script_path = resolve_script_path(global_cfg.get("dumpze_script", "scripts/ze/dumpze.sh"))
    bash_exe = resolve_bash_executable()
    proc = subprocess.run(
        [bash_exe, str(script_path), remote_or_local_path],
        cwd=str(dest_dir),
        env=build_dumpze_env(ze_env_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Echec telechargement dumpze.sh (code {proc.returncode}) : "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )

    expected = dest_dir / posixpath.basename(remote_or_local_path)
    if expected.exists():
        return expected

    zips = list(dest_dir.glob("*.zip"))
    if zips:
        return zips[0]
    raise RuntimeError(f"Aucun fichier .zip telecharge dans {dest_dir}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_all_refs_from_zip(zip_path: Path) -> dict[str, list[str]]:
    tags: set[str] = set()
    branches: set[str] = set()

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir():
                continue
            m_tag = re.search(r"\.git/refs/tags/(.+)$", name)
            if m_tag:
                tags.add(m_tag.group(1))
            m_head = re.search(r"\.git/refs/heads/(.+)$", name)
            if m_head:
                branches.add(m_head.group(1))
            if name.endswith(".git/packed-refs"):
                raw = zf.read(name).decode("utf-8", errors="replace")
                for line in raw.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("^"):
                        continue
                    parts = line.split()
                    if len(parts) >= 2:
                        ref_name = parts[1]
                        if ref_name.startswith("refs/tags/"):
                            tags.add(ref_name[len("refs/tags/"):])
                        elif ref_name.startswith("refs/heads/"):
                            branches.add(ref_name[len("refs/heads/"):])

    sorted_tags = sorted(tags, key=lambda v: (parse_version_key(v), v), reverse=True)
    sorted_branches = sorted(branches)
    return {"tags": sorted_tags, "branches": sorted_branches}


def extract_latest_ref_from_zip(zip_path: Path) -> str | None:
    refs = extract_all_refs_from_zip(zip_path)
    if refs["tags"]:
        return refs["tags"][0]
    if "main" in refs["branches"]:
        return "main"
    if "master" in refs["branches"]:
        return "master"
    if refs["branches"]:
        return refs["branches"][0]
    return None


def parse_sonar_key_from_pom_xml(pom_text: str) -> str:
    """
    Extrait groupId:artifactId d'un pom.xml Maven (gere l'heritage <parent><groupId>).
    """
    root = ET.fromstring(pom_text)

    def tag(el: ET.Element, name: str) -> str:
        for child in el:
            if child.tag.split("}")[-1] == name:
                return (child.text or "").strip()
        return ""

    gid = tag(root, "groupId")
    if not gid:
        for child in root:
            if child.tag.split("}")[-1] == "parent":
                gid = tag(child, "groupId")
                break
    aid = tag(root, "artifactId")
    return f"{gid}:{aid}" if gid and aid else ""


def detect_sonar_key_from_gitlab(
    global_cfg: dict[str, Any],
    gitlab_project_path: str,
    ref: str = "",
    pom_subdir: str = "",
) -> str:
    """
    Recupere le fichier pom.xml (racine ou dans pom_subdir) via l'API GitLab pour deduire groupId:artifactId.
    """
    gitlab_url = (global_cfg.get("gitlab_url") or "").rstrip("/")
    api_token = (global_cfg.get("gitlab_api_token") or "").strip()
    if not gitlab_url or not gitlab_project_path:
        raise RuntimeError("gitlab_url et gitlab_project_path sont requis.")

    encoded_proj = urllib.parse.quote(gitlab_project_path.strip(), safe="")
    insecure = bool(global_cfg.get("gitlab_insecure_tls", False))
    ssl_ctx = ssl._create_unverified_context() if insecure else None

    headers = {"Accept": "application/json"}
    if api_token:
        headers["PRIVATE-TOKEN"] = api_token

    if not ref:
        # Recupere la branche par defaut du projet GitLab
        proj_req = urllib.request.Request(f"{gitlab_url}/api/v4/projects/{encoded_proj}", headers=headers)
        with urllib.request.urlopen(proj_req, timeout=20, context=ssl_ctx) as resp:
            proj_meta = json.loads(resp.read().decode("utf-8"))
            ref = proj_meta.get("default_branch") or "main"

    clean_sub = pom_subdir.strip().strip("/")
    pom_rel_path = f"{clean_sub}/pom.xml" if clean_sub else "pom.xml"
    encoded_pom_path = urllib.parse.quote(pom_rel_path, safe="")
    q = urllib.parse.urlencode({"ref": ref})
    pom_url = f"{gitlab_url}/api/v4/projects/{encoded_proj}/repository/files/{encoded_pom_path}/raw?{q}"
    req = urllib.request.Request(pom_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl_ctx) as resp:
            pom_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Impossible de lire {pom_rel_path} sur GitLab (HTTP {exc.code}) : {body}") from exc

    key = parse_sonar_key_from_pom_xml(pom_text)
    if not key:
        raise RuntimeError(f"groupId:artifactId introuvable dans {pom_rel_path}.")
    return key


def fetch_gitlab_repo_tags_with_dates(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    max_pages: int = 3,
) -> tuple[list[str], dict[str, str]]:
    """
    Liste les tags Git du depot projet et leurs dates (YYYY-MM-DD) directement via l'API GitLab.
    Gere automatiquement le fallback par ID numerique si le reverse-proxy (Nginx) decode %2F.
    """
    gitlab_url = (global_cfg.get("gitlab_url") or "").strip().rstrip("/")
    api_token = (global_cfg.get("gitlab_api_token") or "").strip()
    gitlab_path = (project.get("gitlab_project_path") or "").strip()
    if not gitlab_url or not gitlab_path or not api_token:
        return [], {}

    def _fetch_for_ref(proj_ref: str) -> tuple[list[str], dict[str, str]]:
        tags: list[str] = []
        tag_dates: dict[str, str] = {}
        for page in range(1, max_pages + 1):
            url = f"{gitlab_url}/api/v4/projects/{proj_ref}/repository/tags?per_page=100&page={page}"
            data = _gitlab_api_get(global_cfg, url, expect_json=True)
            if not isinstance(data, list) or not data:
                break
            for entry in data:
                name = str(entry.get("name") or "").strip()
                if not name:
                    continue
                if name not in tags:
                    tags.append(name)
                commit = entry.get("commit") if isinstance(entry.get("commit"), dict) else {}
                raw_dt = str(
                    commit.get("committed_date")
                    or commit.get("authored_date")
                    or commit.get("created_at")
                    or ""
                ).strip()
                if len(raw_dt) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", raw_dt):
                    tag_dates[name] = raw_dt[:10]
            if len(data) < 100:
                break
        return tags, tag_dates

    encoded = urllib.parse.quote(gitlab_path, safe="")
    try:
        raw_tags, raw_dates = _fetch_for_ref(encoded)
    except Exception as exc:
        # Fallback si Nginx decode %2F -> recherche par nom pour resoudre l'ID numerique
        if "/" in gitlab_path and "404" in str(exc):
            base_name = gitlab_path.rstrip("/").split("/")[-1]
            search_url = f"{gitlab_url}/api/v4/projects?search={urllib.parse.quote(base_name)}&per_page=50"
            matches = _gitlab_api_get(global_cfg, search_url, expect_json=True)
            resolved_id = None
            if isinstance(matches, list):
                low_target = gitlab_path.strip("/").lower()
                for m in matches:
                    if str(m.get("path_with_namespace") or "").strip("/").lower() == low_target:
                        resolved_id = str(m.get("id"))
                        break
            if not resolved_id:
                raise
            raw_tags, raw_dates = _fetch_for_ref(resolved_id)
        else:
            raise

    # Exclure les tags provisoires selon les mots-cles globaux (ex: provisoire,prov)
    excl_raw = str(global_cfg.get("ze_exclude_keywords") or "").strip()
    excl_words = [w.strip().lower() for w in excl_raw.split(",") if w.strip()]
    if excl_words:
        raw_tags = [t for t in raw_tags if not any(w in t.lower() for w in excl_words)]
        raw_dates = {t: d for t, d in raw_dates.items() if t in raw_tags}
    return raw_tags, raw_dates


def fetch_gitlab_repo_tags(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    max_pages: int = 3,
) -> list[str]:
    tags, _ = fetch_gitlab_repo_tags_with_dates(global_cfg, project, max_pages=max_pages)
    return tags


def fetch_gitlab_repo_branches(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    max_pages: int = 3,
) -> list[dict[str, Any]]:
    """
    Liste les branches Git du depot projet via l'API GitLab (avec date du dernier commit).
    Gere le fallback par ID numerique si le reverse-proxy (Nginx) decode %2F.
    """
    gitlab_url = (global_cfg.get("gitlab_url") or "").strip().rstrip("/")
    api_token = (global_cfg.get("gitlab_api_token") or "").strip()
    gitlab_path = (project.get("gitlab_project_path") or "").strip()
    if not gitlab_url or not gitlab_path or not api_token:
        return []

    def _fetch_for_ref(proj_ref: str) -> list[dict[str, Any]]:
        branches: list[dict[str, Any]] = []
        seen: set[str] = set()
        for page in range(1, max_pages + 1):
            url = f"{gitlab_url}/api/v4/projects/{proj_ref}/repository/branches?per_page=100&page={page}"
            data = _gitlab_api_get(global_cfg, url, expect_json=True)
            if not isinstance(data, list) or not data:
                break
            for entry in data:
                name = str(entry.get("name") or "").strip()
                if not name or name in seen:
                    continue
                seen.add(name)
                commit = entry.get("commit") if isinstance(entry.get("commit"), dict) else {}
                raw_dt = str(
                    commit.get("committed_date")
                    or commit.get("authored_date")
                    or commit.get("created_at")
                    or ""
                ).strip()
                dt = raw_dt[:10] if (len(raw_dt) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", raw_dt)) else ""
                branches.append({
                    "name": name,
                    "date": dt,
                    "default": bool(entry.get("default", False)),
                })
            if len(data) < 100:
                break
        return branches

    encoded = urllib.parse.quote(gitlab_path, safe="")
    try:
        return _fetch_for_ref(encoded)
    except Exception as exc:
        if "/" in gitlab_path and "404" in str(exc):
            base_name = gitlab_path.rstrip("/").split("/")[-1]
            search_url = f"{gitlab_url}/api/v4/projects?search={urllib.parse.quote(base_name)}&per_page=50"
            matches = _gitlab_api_get(global_cfg, search_url, expect_json=True)
            resolved_id = None
            if isinstance(matches, list):
                low_target = gitlab_path.strip("/").lower()
                for m in matches:
                    if str(m.get("path_with_namespace") or "").strip("/").lower() == low_target:
                        resolved_id = str(m.get("id"))
                        break
            if not resolved_id:
                raise
            return _fetch_for_ref(resolved_id)
        raise


def _match_sonar_server_id(candidate: str, servers: list[dict[str, Any]]) -> dict[str, Any] | None:
    c = candidate.strip()
    if not c:
        return None
    for s in servers:
        if s.get("id") == c:
            return s
    # Correspondance souple par suffixe d'ID ou d'URL
    for s in servers:
        sid = s.get("id", "")
        if sid.lower().endswith(c.lower()) or s.get("url", "").rstrip("/").endswith(c):
            return s
    return None


def resolve_project_sonar_servers(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    server_ids_override: list[str] | str | None = None,
) -> list[dict[str, Any]]:
    """
    Retourne la liste des serveurs SonarQube selectionnes pour un projet.
    Supporte la selection multiple (`sonar_server_ids`) et la compatibilite `sonar_version`.
    """
    all_servers = global_cfg.get("sonar_servers") or []
    if not all_servers:
        return []

    raw_ids: list[str] = []
    if server_ids_override is not None:
        if isinstance(server_ids_override, str):
            raw_ids = [x.strip() for x in server_ids_override.split(",") if x.strip()]
        else:
            raw_ids = [str(x).strip() for x in server_ids_override if str(x).strip()]
    elif project.get("sonar_server_ids"):
        raw_ids = [str(x).strip() for x in project["sonar_server_ids"] if str(x).strip()]
    elif project.get("sonar_version"):
        raw_ids = [str(project["sonar_version"]).strip()]

    selected: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for cid in raw_ids:
        srv = _match_sonar_server_id(cid, all_servers)
        if srv and srv["id"] not in seen_ids:
            seen_ids.add(srv["id"])
            selected.append(srv)

    if not selected:
        selected.append(all_servers[0])
    return selected


def fetch_sonar_server_analysis(
    sonar_server: dict[str, Any],
    project_key: str,
    fallback_insecure: bool = False,
) -> dict[str, Any]:
    server_id = sonar_server.get("id", "")
    server_name = sonar_server.get("name") or server_id
    sonar_url = (sonar_server.get("url") or "").strip().rstrip("/")
    sonar_token = (sonar_server.get("token") or "").strip()
    insecure = bool(sonar_server.get("insecure_tls", fallback_insecure))

    if not sonar_url or not project_key:
        return {
            "server_id": server_id,
            "server_name": server_name,
            "configured": False,
            "sonar_url": sonar_url,
            "project_key": project_key,
            "last_version": None,
            "last_date": None,
            "versions": [],
            "message": "Cle SonarQube (sonar_project_key) ou URL non renseignee.",
        }

    query = urllib.parse.urlencode({"project": project_key, "ps": 100})
    endpoint = f"{sonar_url}/api/project_analyses/search?{query}"
    headers = {"Accept": "application/json"}
    if sonar_token:
        auth = base64.b64encode(f"{sonar_token}:".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {auth}"

    req = urllib.request.Request(endpoint, headers=headers)
    ssl_ctx = ssl._create_unverified_context() if insecure else None

    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl_ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        if exc.code == 404:
            return {
                "server_id": server_id,
                "server_name": server_name,
                "configured": True,
                "exists": False,
                "project_exists": False,
                "sonar_url": sonar_url,
                "project_key": project_key,
                "last_version": None,
                "last_date": None,
                "versions": [],
                "message": "Projet introuvable dans SonarQube (HTTP 404).",
            }
        return {
            "server_id": server_id,
            "server_name": server_name,
            "configured": True,
            "exists": None,
            "project_exists": None,
            "sonar_url": sonar_url,
            "project_key": project_key,
            "last_version": None,
            "last_date": None,
            "versions": [],
            "error": f"Sonar HTTP {exc.code} : {body}",
        }
    except Exception as exc:
        return {
            "server_id": server_id,
            "server_name": server_name,
            "configured": True,
            "exists": None,
            "project_exists": None,
            "sonar_url": sonar_url,
            "project_key": project_key,
            "last_version": None,
            "last_date": None,
            "versions": [],
            "error": f"Connexion Sonar impossible : {exc}",
        }

    analyses = data.get("analyses", [])
    versions: list[str] = []
    last_version = None
    last_date = None
    for a in analyses:
        candidates_v: list[str] = []
        pv = (a.get("projectVersion") or "").strip()
        if pv:
            candidates_v.append(pv)
        for ev in a.get("events") or []:
            if (ev.get("category") or "").upper() == "VERSION":
                ev_name = (ev.get("name") or "").strip()
                if ev_name and ev_name not in candidates_v:
                    candidates_v.append(ev_name)
        for v in candidates_v:
            if last_version is None:
                last_version = v
                last_date = a.get("date")
            if v not in versions:
                versions.append(v)

    return {
        "server_id": server_id,
        "server_name": server_name,
        "configured": True,
        "exists": bool(analyses),
        "project_exists": True,
        "sonar_url": sonar_url,
        "project_key": project_key,
        "last_version": last_version,
        "last_date": last_date,
        "versions": versions,
        "message": (
            f"Dernier build Sonar : {last_version}"
            if last_version
            else "Projet present dans SonarQube (aucune analyse pour le moment)."
        ),
    }


def create_sonar_project(
    sonar_server: dict[str, Any],
    project_key: str,
    project_name: str,
    fallback_insecure: bool = False,
) -> dict[str, Any]:
    """Cree un projet dans SonarQube via POST /api/projects/create."""
    server_id = sonar_server.get("id", "")
    server_name = sonar_server.get("name") or server_id
    sonar_url = (sonar_server.get("url") or "").strip().rstrip("/")
    sonar_token = (sonar_server.get("token") or "").strip()
    insecure = bool(sonar_server.get("insecure_tls", fallback_insecure))
    clean_key = (project_key or "").strip()
    clean_name = (project_name or clean_key).strip()

    if not sonar_url or not clean_key:
        return {
            "ok": False,
            "server_id": server_id,
            "server_name": server_name,
            "project_key": clean_key,
            "error": "URL SonarQube ou cle projet manquante.",
        }

    endpoint = f"{sonar_url}/api/projects/create"
    payload = urllib.parse.urlencode({"project": clean_key, "name": clean_name}).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    if sonar_token:
        auth = base64.b64encode(f"{sonar_token}:".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {auth}"

    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    ssl_ctx = ssl._create_unverified_context() if insecure else None

    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl_ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {
            "ok": True,
            "server_id": server_id,
            "server_name": server_name,
            "sonar_url": sonar_url,
            "project_key": clean_key,
            "project_name": clean_name,
            "project": data.get("project", {}),
            "message": f"Projet '{clean_key}' cree avec succes sur {server_name}.",
        }
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {
            "ok": False,
            "server_id": server_id,
            "server_name": server_name,
            "sonar_url": sonar_url,
            "project_key": clean_key,
            "error": f"Sonar HTTP {exc.code} : {body}",
        }
    except Exception as exc:
        return {
            "ok": False,
            "server_id": server_id,
            "server_name": server_name,
            "sonar_url": sonar_url,
            "project_key": clean_key,
            "error": f"Connexion Sonar impossible : {exc}",
        }


def fetch_sonar_latest_analysis(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    sonar_key_override: str | None = None,
    sonar_version_override: str | None = None,
    sonar_server_ids_override: list[str] | str | None = None,
) -> dict[str, Any]:
    project_key = (sonar_key_override or project.get("sonar_project_key") or "").strip()
    servers = resolve_project_sonar_servers(
        global_cfg,
        project,
        server_ids_override=sonar_server_ids_override or sonar_version_override,
    )
    fallback_insecure = bool(global_cfg.get("sonar_insecure_tls", False))

    per_server = [
        fetch_sonar_server_analysis(srv, project_key, fallback_insecure=fallback_insecure)
        for srv in servers
    ]

    primary = per_server[0] if per_server else {
        "configured": False,
        "project_key": project_key,
        "last_version": None,
        "last_date": None,
        "versions": [],
    }
    return {
        **primary,
        "servers": per_server,
    }


def _emit(cb: ProgressCallback | None, step: str, percent: int, detail: str) -> None:
    if cb:
        cb(step, percent, detail)


def is_release_version(ver: str) -> bool:
    """Retourne True uniquement pour les versions release numeriques (ex: 2026.1, 2026.1.0.0, v2.3.4)."""
    s = (ver or "").strip()
    if not s:
        return False
    return bool(re.match(r"^v?\d+(?:\.\d+){1,4}$", s, re.IGNORECASE))


def check_project_versions(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    state: dict[str, Any] | None = None,
    ze_env_path: Path = DEFAULT_ZE_ENV_PATH,
    all_dumps_cache: list[str] | None = None,
    sonar_key_override: str | None = None,
    sonar_version_override: str | None = None,
    sonar_server_ids_override: list[str] | str | None = None,
    progress_cb: ProgressCallback | None = None,
    log_path: Path = DEFAULT_LOG_PATH,
) -> dict[str, Any]:
    proj_id = project["id"]
    proj_name = project.get("name", proj_id)
    append_log(log_path, "STEP", f"[{proj_name}] [ETAPE 1/4] Interrogation des serveurs SonarQube...")
    _emit(progress_cb, "Étape 1/4 · SonarQube", 15, "Interrogation des serveurs SonarQube...")
    sonar_info = fetch_sonar_latest_analysis(
        global_cfg,
        project,
        sonar_key_override=sonar_key_override,
        sonar_version_override=sonar_version_override,
        sonar_server_ids_override=sonar_server_ids_override,
    )
    for srv in sonar_info.get("servers") or [sonar_info]:
        s_lbl = srv.get("server_name") or srv.get("server_id") or "Sonar"
        if srv.get("error"):
            append_log(log_path, "WARN", f"[{proj_name}] Sonar [{s_lbl}] erreur : {srv['error']}")
        elif not srv.get("configured"):
            append_log(log_path, "INFO", f"[{proj_name}] Sonar [{s_lbl}] non configure (cle ou URL manquante).")
        else:
            append_log(
                log_path,
                "INFO",
                f"[{proj_name}] Sonar [{s_lbl}] (cle={srv.get('project_key')}) : "
                f"{len(srv.get('versions') or [])} version(s) scannee(s), dernier={srv.get('last_version') or 'aucun'}.",
            )

    ze_pattern = (project.get("ze_pattern") or "").strip()
    ze_items: list[dict[str, Any]] = []
    ze_error = None
    if ze_pattern:
        append_log(log_path, "STEP", f"[{proj_name}] [ETAPE 2/4] Listage des livrables ZE ({ze_pattern})...")
        _emit(progress_cb, "Étape 2/4 · Listage ZE", 40, f"Analyse de l'arborescence ZE ({ze_pattern})...")
        try:
            dumps = list_ze_dumps(
                global_cfg,
                pattern=ze_pattern,
                ze_env_path=ze_env_path,
                all_dumps_cache=all_dumps_cache,
            )
            for dump_path in dumps:
                ver = extract_version_from_ze_path(dump_path)
                ze_items.append({"path": dump_path, "version": ver, "source": "ze"})
            ze_items.sort(
                key=lambda item: (parse_version_key(item["version"]), item["path"]),
                reverse=True,
            )
            append_log(log_path, "INFO", f"[{proj_name}] {len(ze_items)} livrable(s) ZE retenu(s) apres filtrage des provisoires.")
        except Exception as exc:
            ze_error = str(exc)
            append_log(log_path, "ERROR", f"[{proj_name}] Echec listage ZE : {ze_error}")

    # Etape 3/4 : Recuperation des tags GitLab (permet de lister toutes les versions/tags meme si absents de la ZE)
    cached_tags: list[str] = []
    if state:
        cached_tags = list(state.get("projects", {}).get(proj_id, {}).get("known_git_tags", []) or [])
    gitlab_tags: list[str] = []
    git_tag_dates: dict[str, str] = {}
    if project.get("gitlab_project_path") and global_cfg.get("gitlab_url") and global_cfg.get("gitlab_api_token"):
        append_log(log_path, "STEP", f"[{proj_name}] [ETAPE 3/4] Recuperation des tags GitLab ({project.get('gitlab_project_path')})...")
        _emit(progress_cb, "Étape 3/4 · Tags GitLab", 65, "Interrogation des tags GitLab...")
        try:
            gitlab_tags, git_tag_dates = fetch_gitlab_repo_tags_with_dates(global_cfg, project)
            append_log(log_path, "INFO", f"[{proj_name}] {len(gitlab_tags)} tag(s) GitLab detecte(s).")
        except Exception as exc:
            append_log(log_path, "WARN", f"[{proj_name}] Impossible de lister les tags GitLab : {exc}")

    known_git_tags: list[str] = []
    for t in gitlab_tags + cached_tags:
        if t and t not in known_git_tags:
            known_git_tags.append(t)

    # Fusion des candidats pour la detection/proposition : uniquement les versions release
    # (les tags non-release restent disponibles dans known_git_tags pour selection manuelle dans le modal)
    release_ze_items = [it for it in ze_items if is_release_version(it.get("version") or "")]
    ze_norm_versions = {normalize_version_tag(it["version"]) for it in release_ze_items if it.get("version")}
    all_candidates: list[dict[str, Any]] = list(release_ze_items)
    for tag in known_git_tags:
        if not is_release_version(tag):
            continue
        nt = normalize_version_tag(tag)
        if nt and nt in ze_norm_versions:
            continue
        all_candidates.append({"path": "", "version": tag, "source": "git"})

    append_log(log_path, "STEP", f"[{proj_name}] [ETAPE 4/4] Comparaison par serveur Sonar vs ZE & Tags GitLab (ordre croissant)...")
    _emit(progress_cb, "Étape 4/4 · Comparaison", 85, "Comparaison des versions par serveur SonarQube...")
    srv_list = sonar_info.get("servers") or [sonar_info]
    reachable_servers = [s for s in srv_list if s.get("configured") and not s.get("error")]
    eff_min_version = (project.get("min_version") or global_cfg.get("min_version") or "").strip()

    # Pour chaque candidat (ZE ou tag GitLab), determine par serveur Sonar s'il est deja analyse,
    # s'il respecte min_version et s'il est strictement superieur a la derniere version de ce serveur
    newer_items: list[dict[str, Any]] = []
    for item in all_candidates:
        ver = item["version"]
        below_min = bool(eff_min_version and ver and compare_versions(ver, eff_min_version) < 0)
        analyzed_servers: list[str] = []
        analyzed_server_ids: list[str] = []
        missing_servers: list[str] = []
        missing_server_ids: list[str] = []
        newer_for_servers: list[str] = []
        newer_server_ids: list[str] = []
        older_servers: list[str] = []
        servers_status: dict[str, str] = {}

        for srv in srv_list:
            sid = str(srv.get("server_id") or "")
            s_label = srv.get("server_name") or sid or "Sonar"
            if not srv.get("configured") or srv.get("error"):
                servers_status[sid] = "below_min" if below_min else "unknown"
                continue

            s_vers = srv.get("versions") or []
            s_last = srv.get("last_version")
            s_ref = s_last
            if s_vers:
                try:
                    best_v = max(s_vers, key=parse_version_key)
                    if not s_ref or compare_versions(best_v, s_ref) > 0:
                        s_ref = best_v
                except ValueError:
                    pass

            if version_in_sonar_set(ver, s_vers, item["path"]):
                analyzed_servers.append(s_label)
                if sid:
                    analyzed_server_ids.append(sid)
                servers_status[sid] = "analyzed"
            else:
                missing_servers.append(s_label)
                if sid:
                    missing_server_ids.append(sid)
                if below_min:
                    servers_status[sid] = "below_min"
                elif not s_ref or (ver and compare_versions(ver, s_ref) > 0):
                    newer_for_servers.append(s_label)
                    if sid:
                        newer_server_ids.append(sid)
                    servers_status[sid] = "pending"
                else:
                    older_servers.append(s_label)
                    servers_status[sid] = "older"

        if not reachable_servers:
            if below_min:
                sonar_status = "below_min"
                analyzed_all = False
                is_newer = False
            elif any(s.get("error") for s in srv_list):
                # Serveur(s) Sonar en erreur (ex: 403 / timeout) : ne pas proposer a tort comme "a builder"
                sonar_status = "unknown"
                analyzed_all = False
                is_newer = False
            else:
                sonar_status = "unknown"
                analyzed_all = False
                is_newer = True
        elif not missing_servers:
            sonar_status = "analyzed"
            analyzed_all = True
            is_newer = False
        elif below_min:
            sonar_status = "below_min"
            analyzed_all = False
            is_newer = False
        elif newer_for_servers:
            sonar_status = "partial" if analyzed_servers else "pending"
            analyzed_all = False
            is_newer = True
        else:
            sonar_status = "older"
            analyzed_all = False
            is_newer = False

        item["analyzed_in_sonar"] = analyzed_all
        item["below_min_version"] = below_min
        item["is_newer_than_sonar"] = is_newer
        item["sonar_status"] = sonar_status
        item["analyzed_servers"] = analyzed_servers
        item["analyzed_server_ids"] = analyzed_server_ids
        item["missing_servers"] = missing_servers
        item["missing_server_ids"] = missing_server_ids
        item["newer_server_ids"] = newer_server_ids
        item["servers_status"] = servers_status

        if is_newer:
            newer_items.append(item)

    # Commencer par la version la plus petite (ordre croissant)
    newer_items.sort(key=lambda item: (parse_version_key(item["version"]), item["path"]))

    # Matrice par serveur Sonar (versions deja buildees vs a builder, triees de la plus petite a la plus grande)
    candidates_asc = sorted(all_candidates, key=lambda item: (parse_version_key(item["version"]), item["path"]))
    sonar_matrix: list[dict[str, Any]] = []
    for srv in srv_list:
        sid = str(srv.get("server_id") or "")
        s_label = srv.get("server_name") or sid or "Sonar"
        s_analyzed: list[dict[str, Any]] = []
        s_pending: list[dict[str, Any]] = []
        s_other: list[dict[str, Any]] = []
        for item in candidates_asc:
            st_code = item.get("servers_status", {}).get(sid, "unknown")
            entry = {
                "version": item["version"],
                "path": item["path"],
                "source": item.get("source", "ze" if item["path"] else "git"),
                "status": st_code,
            }
            if st_code == "analyzed":
                s_analyzed.append(entry)
            elif st_code == "pending" or (st_code == "unknown" and not srv.get("error")):
                s_pending.append(entry)
            else:
                s_other.append(entry)
        sonar_matrix.append({
            "server_id": sid,
            "server_name": s_label,
            "project_key": srv.get("project_key") or "",
            "last_version": srv.get("last_version"),
            "configured": bool(srv.get("configured")),
            "error": srv.get("error"),
            "analyzed": s_analyzed,
            "pending": s_pending,
            "other": s_other,
        })

    all_sonar_versions: list[str] = []
    for srv in srv_list:
        for v in srv.get("versions") or []:
            if v not in all_sonar_versions:
                all_sonar_versions.append(v)

    has_new_version = bool(newer_items)
    suggested_dump = newer_items[0]["path"] if newer_items else None
    suggested_version = (newer_items[0]["version"] or None) if newer_items else None
    suggested_source = newer_items[0].get("source", "ze") if newer_items else None
    suggested_server_ids = (
        (newer_items[0].get("newer_server_ids") or newer_items[0].get("missing_server_ids") or [])
        if newer_items
        else []
    )

    result = {
        "checked_at": utc_now_iso(),
        "sonar": sonar_info,
        "sonar_versions": all_sonar_versions,
        "sonar_matrix": sonar_matrix,
        "min_version": eff_min_version,
        "ze_error": ze_error,
        "ze_dumps": ze_items,
        "newer_dumps": newer_items,
        "has_new_version": has_new_version,
        "suggested_dump": suggested_dump,
        "suggested_version": suggested_version,
        "suggested_source": suggested_source,
        "suggested_server_ids": suggested_server_ids,
        "known_git_tags": known_git_tags,
        "known_git_tag_dates": git_tag_dates,
    }

    if state is not None:
        proj_state = state.setdefault("projects", {}).setdefault(proj_id, {})
        proj_state["version_check"] = result
    if has_new_version:
        append_log(
            log_path,
            "INFO",
            f"[{proj_name}] Verification terminee : {len(newer_items)} version(s) a builder — "
            f"prochaine (plus petite) = {suggested_version or suggested_dump} -> serveurs {suggested_server_ids or ['defaut']}.",
        )
    else:
        append_log(log_path, "INFO", f"[{proj_name}] Verification terminee : a jour avec SonarQube.")
    _emit(progress_cb, "Terminé", 100, "Vérification terminée.")
    return result


def check_version_already_in_sonar(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    target_version: str | None,
    dump_path: str = "",
    sonar_key_override: str | None = None,
    sonar_version_override: str | None = None,
    sonar_server_ids_override: list[str] | str | None = None,
) -> dict[str, Any]:
    """
    Verifie dans SonarQube si `target_version` (ou le chemin `dump_path`) est deja analysee
    sur l'ensemble des serveurs Sonar cibles pour la cle du projet.
    """
    ver = (target_version or "").strip() or (extract_version_from_ze_path(dump_path) if dump_path else "")
    sonar_info = fetch_sonar_latest_analysis(
        global_cfg,
        project,
        sonar_key_override=sonar_key_override,
        sonar_version_override=sonar_version_override,
        sonar_server_ids_override=sonar_server_ids_override,
    )
    srv_list = sonar_info.get("servers") or [sonar_info]
    reachable = [s for s in srv_list if s.get("configured") and not s.get("error")]

    scanned_servers: list[str] = []
    scanned_server_ids: list[str] = []
    missing_servers: list[str] = []
    missing_server_ids: list[str] = []
    if ver or dump_path:
        for srv in reachable:
            sid = str(srv.get("server_id") or "")
            label = srv.get("server_name") or sid or "Sonar"
            if version_in_sonar_set(ver, srv.get("versions") or [], dump_path):
                scanned_servers.append(label)
                if sid:
                    scanned_server_ids.append(sid)
            else:
                missing_servers.append(label)
                if sid:
                    missing_server_ids.append(sid)

    already_analyzed = bool(reachable) and bool(scanned_servers) and not missing_servers
    return {
        "already_analyzed": already_analyzed,
        "version": ver,
        "project_key": sonar_info.get("project_key") or "",
        "scanned_servers": scanned_servers,
        "scanned_server_ids": scanned_server_ids,
        "missing_servers": missing_servers,
        "missing_server_ids": missing_server_ids,
        "sonar": sonar_info,
    }


def push_zip_via_remote_ssh(
    global_cfg: dict[str, Any],
    zip_path: Path,
    gitlab_repo_url: str,
) -> None:
    user, host, port, ssh_opts = _build_remote_ssh_opts(global_cfg)
    incoming_dir = global_cfg.get("remote_incoming_dir", "/opt/gitdata/tma-import/incoming")
    import_script = global_cfg.get("remote_import_script", "/opt/gitdata/tma-import/import-tma-zip.sh")
    remote_zip = f"{incoming_dir.rstrip('/')}/{zip_path.name}"

    mkdir_cmd = ["ssh", "-p", port, *ssh_opts, f"{user}@{host}", f"mkdir -p '{incoming_dir}'"]
    res = subprocess.run(mkdir_cmd, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise RuntimeError(f"SSH mkdir echoue : {res.stderr.strip()}")

    scp_cmd = ["scp", "-P", port, *ssh_opts, str(zip_path), f"{user}@{host}:{remote_zip}"]
    res = subprocess.run(scp_cmd, capture_output=True, text=True, timeout=300)
    if res.returncode != 0:
        raise RuntimeError(f"SCP echoue : {res.stderr.strip()}")

    env_prefix = f"GITLAB_SINGLE_REPO_URL='{gitlab_repo_url}' " if gitlab_repo_url else ""
    import_cmd = [
        "ssh", "-p", port, *ssh_opts, f"{user}@{host}",
        f"{env_prefix}'{import_script}' '{remote_zip}'",
    ]
    res = subprocess.run(import_cmd, capture_output=True, text=True, timeout=600)
    if res.returncode != 0:
        raise RuntimeError(f"import-tma-zip.sh echoue : {res.stderr.strip() or res.stdout.strip()}")


def _resolve_local_git_push_url(
    gitlab_repo_url: str,
    global_cfg: dict[str, Any] | None = None,
    project: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """
    Determine l'URL cible pour `git push` en mode local_git.
    Si `gitlab_url` et `gitlab_api_token` sont configures, utilise HTTPS avec `oauth2:<token>`
    (meme si `gitlab_repo_url` est en SSH `git@...` et que `gitlab_project_path` est renseigne).
    Retourne (push_url, token_to_mask).
    """
    g = global_cfg or {}
    p = project or {}
    token = (g.get("gitlab_api_token") or "").strip()
    gitlab_url = (g.get("gitlab_url") or "").strip().rstrip("/")
    proj_path = (p.get("gitlab_project_path") or "").strip().strip("/")
    raw_url = (gitlab_repo_url or "").strip()

    def _inject_token(http_url: str, tok: str) -> str:
        parsed = urllib.parse.urlsplit(http_url)
        if parsed.username or not tok:
            return http_url
        enc_tok = urllib.parse.quote(tok, safe="")
        netloc = f"oauth2:{enc_tok}@{parsed.netloc}"
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))

    if raw_url.startswith(("http://", "https://")):
        return _inject_token(raw_url, token), token

    if gitlab_url.startswith(("http://", "https://")) and token and proj_path:
        https_repo = f"{gitlab_url}/{proj_path}"
        if not https_repo.endswith(".git"):
            https_repo += ".git"
        return _inject_token(https_repo, token), token

    return raw_url, token


def push_zip_via_local_git(
    zip_path: Path,
    gitlab_repo_url: str,
    global_cfg: dict[str, Any] | None = None,
    project: dict[str, Any] | None = None,
) -> None:
    push_url, token_to_mask = _resolve_local_git_push_url(gitlab_repo_url, global_cfg=global_cfg, project=project)
    if not push_url:
        raise RuntimeError("gitlab_repo_url (ou gitlab_url + gitlab_project_path) est obligatoire en mode push local_git.")

    insecure_tls = bool((global_cfg or {}).get("gitlab_insecure_tls", False))
    git_base = ["git", "-c", "safe.directory=*"]
    if insecure_tls:
        git_base += ["-c", "http.sslVerify=false"]
    git_env = os.environ.copy()
    git_env["GIT_TERMINAL_PROMPT"] = "0"

    def _mask(msg: str) -> str:
        if token_to_mask:
            enc = urllib.parse.quote(token_to_mask, safe="")
            msg = msg.replace(token_to_mask, "***").replace(enc, "***")
        return msg

    with tempfile.TemporaryDirectory(prefix="tma_push_") as tmp:
        tmp_path = Path(tmp)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(tmp_path)

        git_dirs = sorted(p.parent for p in tmp_path.rglob(".git") if p.is_dir())
        if not git_dirs:
            raise RuntimeError(f"Aucun depot .git trouve dans {zip_path.name}")

        for repo_dir in git_dirs:
            subprocess.run(
                [*git_base, "-C", str(repo_dir), "remote", "remove", "gitlab-target"],
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [*git_base, "-C", str(repo_dir), "remote", "add", "gitlab-target", push_url],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            res_all = subprocess.run(
                [*git_base, "-C", str(repo_dir), "push", "gitlab-target", "--all"],
                capture_output=True,
                text=True,
                env=git_env,
                timeout=300,
            )
            if res_all.returncode != 0:
                raise RuntimeError(f"git push --all echoue : {_mask(res_all.stderr.strip())}")
            res_tags = subprocess.run(
                [*git_base, "-C", str(repo_dir), "push", "gitlab-target", "--tags"],
                capture_output=True,
                text=True,
                env=git_env,
                timeout=300,
            )
            if res_tags.returncode != 0:
                raise RuntimeError(f"git push --tags echoue : {_mask(res_tags.stderr.strip())}")


def resolve_ci_project_target(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
) -> tuple[str, bool, str]:
    """
    Retourne (ci_project_path, is_central_builder, central_ref).
    Si gitlab_ci_project_path est defini (sur le projet ou en global), le pipeline
    est declenche sur ce projet central (contenant .gitlab-ci.yml et build.sh),
    et GIT_REPO_URL indique le depot de l'application a cloner/builder.
    """
    app_project_path = (project.get("gitlab_project_path") or "").strip()
    central_path = (
        project.get("gitlab_ci_project_path")
        or global_cfg.get("gitlab_ci_project_path")
        or ""
    ).strip()
    central_ref = (global_cfg.get("gitlab_ci_ref") or "main").strip() or "main"
    if central_path:
        return central_path, (central_path != app_project_path), central_ref
    return app_project_path, False, central_ref


def sync_config_to_gitlab_ci(
    global_cfg: dict[str, Any],
    ze_env_path: Path = DEFAULT_ZE_ENV_PATH,
    log_path: Path = DEFAULT_LOG_PATH,
) -> dict[str, Any]:
    """
    Synchronise la configuration (tokens/URLs SonarQube, ZE SFTP, SSH serveur de build)
    vers Settings -> CI/CD -> Variables du projet GitLab CI central (protected=False, masked=True pour les secrets).
    """
    gitlab_url = (global_cfg.get("gitlab_url") or "").strip().rstrip("/")
    api_token = (global_cfg.get("gitlab_api_token") or "").strip()
    ci_proj = (global_cfg.get("gitlab_ci_project_path") or "").strip()
    if not gitlab_url or not api_token or not ci_proj:
        raise RuntimeError(
            "gitlab_url, gitlab_api_token et gitlab_ci_project_path sont requis pour synchroniser les variables GitLab CI."
        )

    encoded_proj = urllib.parse.quote(ci_proj, safe="")
    insecure = bool(global_cfg.get("gitlab_insecure_tls", False))
    ssl_ctx = ssl._create_unverified_context() if insecure else None
    headers = {
        "PRIVATE-TOKEN": api_token,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    vars_to_sync: list[tuple[str, str, bool]] = []  # (key, value, is_secret)
    for srv in global_cfg.get("sonar_servers") or []:
        sid = str(srv.get("id") or "").strip()
        if not sid:
            continue
        suffix = re.sub(r"[^A-Za-z0-9_]", "_", sid).upper()
        url = str(srv.get("url") or "").strip().rstrip("/")
        tok = str(srv.get("token") or "").strip()
        if url:
            vars_to_sync.append((f"SONAR_HOST_URL_{suffix}", url, False))
        if tok:
            vars_to_sync.append((f"SONAR_TOKEN_{suffix}", tok, True))

    ze = load_ze_env(ze_env_path)
    for k, is_secret in (
        ("ZE_SFTP_HOST", False),
        ("ZE_SFTP_PORT", False),
        ("ZE_SFTP_USER", False),
        ("ZE_SFTP_PASSWORD", True),
        ("ZE_SSH_KEY_PATH", False),
    ):
        val = str(ze.get(k) or "").strip()
        if val:
            vars_to_sync.append((k, val, is_secret))

    if (global_cfg.get("remote_user") or "").strip():
        vars_to_sync.append(("SSH_USER", str(global_cfg["remote_user"]).strip(), False))
    if (global_cfg.get("remote_host") or "").strip():
        vars_to_sync.append(("SSH_HOST", str(global_cfg["remote_host"]).strip(), False))
    if (global_cfg.get("build_work_root") or "").strip():
        vars_to_sync.append(("BUILD_WORK_ROOT", str(global_cfg["build_work_root"]).strip().rstrip("/"), False))
    for ai_cfg_key, ai_env_key, ai_is_secret in (
        ("ai_provider", "AI_PROVIDER", False),
        ("ai_api_url", "AI_API_URL", False),
        ("ai_api_key", "AI_API_KEY", True),
        ("ai_model", "AI_MODEL", False),
        ("ai_max_diff_chars", "AI_MAX_DIFF_CHARS", False),
    ):
        ai_val = str(global_cfg.get(ai_cfg_key) or "").strip()
        if ai_val:
            vars_to_sync.append((ai_env_key, ai_val, ai_is_secret))

    synced: list[str] = []
    errors: list[str] = []
    for var_key, val, is_secret in vars_to_sync:
        can_mask = is_secret and len(val) >= 8 and not any(c.isspace() for c in val)
        payload = json.dumps({
            "key": var_key,
            "value": val,
            "protected": False,
            "masked": can_mask,
        }).encode("utf-8")

        put_url = f"{gitlab_url}/api/v4/projects/{encoded_proj}/variables/{urllib.parse.quote(var_key, safe='')}"
        post_url = f"{gitlab_url}/api/v4/projects/{encoded_proj}/variables"
        try:
            req_put = urllib.request.Request(put_url, data=payload, headers=headers, method="PUT")
            with urllib.request.urlopen(req_put, timeout=15, context=ssl_ctx):
                synced.append(var_key)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                try:
                    req_post = urllib.request.Request(post_url, data=payload, headers=headers, method="POST")
                    with urllib.request.urlopen(req_post, timeout=15, context=ssl_ctx):
                        synced.append(var_key)
                except urllib.error.HTTPError as exc2:
                    body2 = exc2.read().decode("utf-8", errors="replace")
                    msg = f"{var_key} (HTTP {exc2.code}: {body2[:120]})"
                    errors.append(msg)
                    append_log(log_path, "WARN", f"Sync variable GitLab CI echouee : {msg}")
                except Exception as exc2:
                    msg = f"{var_key} ({exc2})"
                    errors.append(msg)
                    append_log(log_path, "WARN", f"Sync variable GitLab CI echouee : {msg}")
            else:
                body = exc.read().decode("utf-8", errors="replace")
                msg = f"{var_key} (HTTP {exc.code}: {body[:120]})"
                errors.append(msg)
                append_log(log_path, "WARN", f"Sync variable GitLab CI echouee : {msg}")
        except Exception as exc:
            msg = f"{var_key} ({exc})"
            errors.append(msg)
            append_log(log_path, "WARN", f"Sync variable GitLab CI echouee : {msg}")

    if synced:
        append_log(log_path, "INFO", f"Variables synchronisees dans GitLab CI ({ci_proj}) : {', '.join(synced)}")
    return {"project": ci_proj, "synced": synced, "errors": errors}


def sync_sonar_tokens_to_gitlab_ci(
    global_cfg: dict[str, Any],
    log_path: Path = DEFAULT_LOG_PATH,
) -> list[str]:
    try:
        res = sync_config_to_gitlab_ci(global_cfg, log_path=log_path)
        return res.get("synced", [])
    except Exception:
        return []


def parse_maven_version_rules(raw: Any) -> list[tuple[str, str]]:
    """
    Parse les regles d'alias Maven par version.
    Formats supportes :
      - Chaine separee par retours a la ligne ou virgules : '2025.*=mvn_java8, 2026.*=mvn_m1-2'
      - Liste de dicts : [{'pattern': '2025.*', 'alias': 'mvn_java8'}]
    """
    rules: list[tuple[str, str]] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                pat = str(item.get("pattern") or "").strip()
                al = str(item.get("alias") or "").strip()
                if pat and al:
                    rules.append((pat, al))
        return rules
    if isinstance(raw, str):
        for chunk in re.split(r"[\r\n,;]+", raw):
            part = chunk.strip()
            if not part or "=" not in part:
                continue
            pat, al = part.split("=", 1)
            pat = pat.strip()
            al = al.strip()
            if pat and al:
                rules.append((pat, al))
    return rules


def resolve_maven_alias(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    target_version: str = "",
    alias_override: str | None = None,
) -> dict[str, str]:
    """
    Resout l'alias Java/Maven a utiliser pour un projet et une version donnee.
    Priorite :
      1. alias_override (choisi manuellement pour ce build ; '__default__' force la conf par defaut)
      2. Regles par version du projet (maven_version_rules, glob fnmatch)
      3. Alias par defaut du projet (default_maven_alias)
      4. Aucun (conf par defaut du serveur de build)
    """
    chosen_name = ""
    if alias_override is not None:
        raw_ov = str(alias_override).strip()
        if raw_ov == "__default__":
            return {"name": "", "java_home": "", "mvn_bin": ""}
        if raw_ov:
            chosen_name = raw_ov

    if not chosen_name and target_version:
        ver_low = target_version.strip().lower()
        ver_norm = normalize_version_tag(target_version)
        for pat, al in parse_maven_version_rules(project.get("maven_version_rules")):
            pat_low = pat.lower()
            if fnmatch.fnmatchcase(ver_low, pat_low) or (ver_norm and fnmatch.fnmatchcase(ver_norm, pat_low)):
                chosen_name = al
                break

    if not chosen_name:
        chosen_name = str(project.get("default_maven_alias") or "").strip()

    if not chosen_name:
        return {"name": "", "java_home": "", "mvn_bin": ""}

    for entry in (global_cfg.get("maven_aliases") or []):
        if str(entry.get("name") or "").strip().lower() == chosen_name.lower():
            return {
                "name": str(entry.get("name") or chosen_name).strip(),
                "java_home": str(entry.get("java_home") or "").strip(),
                "mvn_bin": str(entry.get("mvn_bin") or "").strip(),
            }

    # Alias non declare dans global.maven_aliases : passe quand meme son nom a build.sh (resolution ~/.bashrc)
    return {"name": chosen_name, "java_home": "", "mvn_bin": ""}


def resolve_previous_sonar_version(
    proj_state: dict[str, Any] | None,
    target_version: str,
) -> str:
    """
    Determine la derniere version deja buildee dans SonarQube strictement inferieure
    a target_version (ex: si Sonar a 2025.1.0.1 et cible=2025.3.0.2, retourne 2025.1.0.1
    meme si Git contient 2025.2.1.5).
    """
    if not proj_state:
        return ""
    vc = proj_state.get("version_check") or {}
    sonar_vers: list[str] = []
    for v in vc.get("sonar_versions") or []:
        if v and v not in sonar_vers:
            sonar_vers.append(str(v).strip())
    sonar_obj = vc.get("sonar") or {}
    for srv in sonar_obj.get("servers") or [sonar_obj]:
        if not isinstance(srv, dict):
            continue
        for v in srv.get("versions") or []:
            sv = str(v).strip()
            if sv and sv not in sonar_vers:
                sonar_vers.append(sv)
        lv = str(srv.get("last_version") or "").strip()
        if lv and lv not in sonar_vers:
            sonar_vers.append(lv)

    if not sonar_vers:
        return ""

    target = (target_version or "").strip()
    if target:
        older = [v for v in sonar_vers if compare_versions(v, target) < 0]
        if older:
            return max(older, key=parse_version_key)
        diff_vers = [v for v in sonar_vers if normalize_version_tag(v) != normalize_version_tag(target)]
        if diff_vers:
            return max(diff_vers, key=parse_version_key)
        return ""

    return max(sonar_vers, key=parse_version_key)


def trigger_gitlab_pipeline(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    ref_override: str | None = None,
    version_override: str | None = None,
    sonar_version_override: str | None = None,
    sonar_key_override: str | None = None,
    sonar_server_ids_override: list[str] | str | None = None,
    pipeline_mode: str = "full",
    ze_dump_path: str | None = None,
    sonar_project_date: str | None = None,
    steps: list[str] | None = None,
    maven_alias_override: str | None = None,
    skip_tests_override: bool | None = None,
    previous_version_override: str | None = None,
    deploy_vars: dict[str, str] | None = None,
) -> dict[str, Any]:
    gitlab_url = (global_cfg.get("gitlab_url") or "").rstrip("/")
    ci_project_path, is_central, central_ref = resolve_ci_project_target(global_cfg, project)
    if not gitlab_url or not ci_project_path:
        raise RuntimeError(
            "gitlab_url et gitlab_ci_project_path (ou gitlab_project_path) sont requis pour declencher GitLab CI."
        )

    encoded_project = urllib.parse.quote(ci_project_path, safe="")
    app_ref = (ref_override or project.get("default_ref") or "main").strip()
    build_version = (version_override or project.get("build_version") or app_ref).strip()
    pipeline_ref = central_ref if is_central else app_ref
    effective_sonar_key = (sonar_key_override or project.get("sonar_project_key") or "").strip()

    servers = resolve_project_sonar_servers(
        global_cfg,
        project,
        server_ids_override=sonar_server_ids_override or sonar_version_override,
    )
    sonar_targets = ",".join(
        f"{s['id']}|{s.get('url', '').rstrip('/')}" for s in servers if s.get("id")
    )
    primary_sonar_id = servers[0]["id"] if servers else str(sonar_version_override or project.get("sonar_version") or "995")

    all_step_flags = (
        ("import", "RUN_IMPORT"),
        ("build", "RUN_BUILD"),
        ("jacoco", "RUN_JACOCO"),
        ("sonar", "RUN_SONAR"),
        ("diff", "RUN_DIFF"),
        ("ai_audit", "RUN_AI_AUDIT"),
        ("deps", "RUN_DEPS_REPORT"),
        ("sonar_report", "RUN_SONAR_REPORT"),
        ("mantis", "RUN_MANTIS"),
        ("summary", "RUN_RQL_SUMMARY"),
        ("deploy", "RUN_DEPLOY"),
    )
    selected_set = {str(s).strip().lower() for s in steps} if steps is not None else None
    effective_mode = "custom" if selected_set is not None else ("sonar_only" if pipeline_mode == "sonar_only" else "full")

    ci_vars: dict[str, str] = {
        "APP_NAME": project.get("name", ""),
        "BUILD_VERSION": build_version,
        "GIT_REF": app_ref,
        "SONAR_VERSION": primary_sonar_id,
        "SONAR_TARGETS": sonar_targets,
        "PIPELINE_MODE": effective_mode,
    }
    if selected_set is not None:
        for step_id, env_name in all_step_flags:
            ci_vars[env_name] = "true" if step_id in selected_set else "false"
    if deploy_vars:
        for dk, dv in deploy_vars.items():
            if dv is not None and str(dv) != "":
                ci_vars[str(dk)] = str(dv)
    git_repo_url = (project.get("gitlab_repo_url") or "").strip()
    if git_repo_url:
        ci_vars["GIT_REPO_URL"] = git_repo_url
    if project.get("maven_profiles"):
        ci_vars["MAVEN_PROFILES"] = str(project["maven_profiles"]).strip()
    eff_skip_tests = (
        bool(skip_tests_override)
        if skip_tests_override is not None
        else bool(project.get("skip_tests", False))
    )
    if eff_skip_tests:
        ci_vars["SKIP_TESTS"] = "true"
    for ai_cfg_key, ai_env_key in (
        ("ai_provider", "AI_PROVIDER"),
        ("ai_api_url", "AI_API_URL"),
        ("ai_api_key", "AI_API_KEY"),
        ("ai_model", "AI_MODEL"),
        ("ai_max_diff_chars", "AI_MAX_DIFF_CHARS"),
    ):
        ai_val = str(global_cfg.get(ai_cfg_key) or "").strip()
        if ai_val:
            ci_vars[ai_env_key] = ai_val
    resolved_mvn = resolve_maven_alias(
        global_cfg,
        project,
        target_version=build_version,
        alias_override=maven_alias_override,
    )
    if resolved_mvn["name"]:
        ci_vars["BUILD_MVN_ALIAS"] = resolved_mvn["name"]
    if resolved_mvn["java_home"]:
        ci_vars["BUILD_JAVA_HOME"] = resolved_mvn["java_home"]
    if resolved_mvn["mvn_bin"]:
        ci_vars["BUILD_MVN_BIN"] = resolved_mvn["mvn_bin"]
    pom_subdir = (project.get("pom_subdir") or "").strip().strip("/")
    if pom_subdir:
        ci_vars["POM_SUBDIR"] = pom_subdir
    build_work_root = (global_cfg.get("build_work_root") or "").strip().rstrip("/")
    if build_work_root:
        ci_vars["BUILD_WORK_ROOT"] = build_work_root
    if effective_sonar_key:
        ci_vars["SONAR_PROJECT_KEY"] = effective_sonar_key
    eff_prev_ver = (previous_version_override or "").strip()
    if eff_prev_ver:
        ci_vars["PREVIOUS_VERSION"] = eff_prev_ver
    eff_sonar_date = (sonar_project_date or "").strip()
    if not eff_sonar_date and ze_dump_path:
        eff_sonar_date = extract_date_from_ze_path(ze_dump_path)
    if eff_sonar_date:
        ci_vars["SONAR_PROJECT_DATE"] = eff_sonar_date
    run_import_enabled = (selected_set is None and pipeline_mode != "sonar_only") or (selected_set is not None and "import" in selected_set)
    if ze_dump_path and run_import_enabled:
        ci_vars["ZE_DUMP_PATH"] = ze_dump_path.strip()

    trigger_token = (project.get("gitlab_trigger_token") or "").strip()
    api_token = (global_cfg.get("gitlab_api_token") or "").strip()

    insecure = bool(global_cfg.get("gitlab_insecure_tls", False))
    ssl_ctx = ssl._create_unverified_context() if insecure else None

    if trigger_token:
        form_fields: list[tuple[str, str]] = [
            ("token", trigger_token),
            ("ref", pipeline_ref),
        ]
        for k, v in ci_vars.items():
            form_fields.append((f"variables[{k}]", v))
        body = urllib.parse.urlencode(form_fields).encode("utf-8")
        url = f"{gitlab_url}/api/v4/projects/{encoded_project}/trigger/pipeline"
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
    elif api_token:
        payload = {
            "ref": pipeline_ref,
            "variables": [{"key": k, "value": v} for k, v in ci_vars.items()],
        }
        body = json.dumps(payload).encode("utf-8")
        url = f"{gitlab_url}/api/v4/projects/{encoded_project}/pipeline"
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "PRIVATE-TOKEN": api_token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
    else:
        raise RuntimeError(
            "Aucun token GitLab configure : renseignez gitlab_trigger_token sur le projet "
            "ou gitlab_api_token dans les parametres globaux."
        )

    try:
        with urllib.request.urlopen(req, timeout=30, context=ssl_ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GitLab API HTTP {exc.code} : {err_body}") from exc


PIPELINE_TERMINAL_STATUSES = {"success", "failed", "canceled", "skipped", "manual"}


def build_initial_pipeline_steps(
    pipeline_mode: str,
    sonar_servers: list[dict[str, Any]],
    selected_steps: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Construit la liste initiale des etapes du pipeline (Import ZE -> Tickets GDA)."""
    if selected_steps is not None:
        sel = {str(s).strip().lower() for s in selected_steps}
        skip_import = "import" not in sel
        skip_build = "build" not in sel
        skip_jacoco = "jacoco" not in sel
        skip_sonar = "sonar" not in sel
        skip_diff = "diff" not in sel
        skip_audit = "ai_audit" not in sel
        skip_deps = "deps" not in sel
        skip_sonar_report = "sonar_report" not in sel
        skip_mantis = "mantis" not in sel
        skip_summary = "summary" not in sel
        skip_deploy = "deploy" not in sel
    else:
        is_sonar_only = pipeline_mode == "sonar_only"
        skip_import = is_sonar_only
        skip_build = is_sonar_only
        skip_jacoco = is_sonar_only
        skip_sonar = False
        skip_diff = is_sonar_only
        skip_audit = is_sonar_only
        skip_deps = is_sonar_only
        skip_sonar_report = False
        skip_mantis = False
        skip_summary = False
        skip_deploy = True

    steps: list[dict[str, Any]] = [
        {
            "id": "import",
            "label": "Import ZE",
            "kind": "import",
            "status": "skipped" if skip_import else "pending",
            "web_url": "",
            "duration": None,
        },
        {
            "id": "build",
            "label": "Build",
            "kind": "build",
            "status": "skipped" if skip_build else "pending",
            "web_url": "",
            "duration": None,
        },
        {
            "id": "jacoco",
            "label": "JaCoCo",
            "kind": "jacoco",
            "status": "skipped" if skip_jacoco else "pending",
            "web_url": "",
            "duration": None,
        },
    ]
    servers = sonar_servers or [{"id": "sonar", "name": "Sonar"}]
    for srv in servers:
        sid = str(srv.get("id") or "sonar")
        sname = str(srv.get("name") or sid)
        steps.append(
            {
                "id": f"sonar:{sid}",
                "server_id": sid,
                "label": f"Sonar · {sname}",
                "kind": "sonar",
                "status": "skipped" if skip_sonar else "pending",
                "web_url": "",
                "duration": None,
            }
        )
    steps.extend(
        [
            {
                "id": "diff",
                "label": "Diff Git",
                "kind": "diff",
                "status": "skipped" if skip_diff else "pending",
                "web_url": "",
                "duration": None,
            },
            {
                "id": "ai_audit",
                "label": "Audit IA",
                "kind": "ai_audit",
                "status": "skipped" if skip_audit else "pending",
                "web_url": "",
                "duration": None,
            },
            {
                "id": "deps",
                "label": "Dépendances",
                "kind": "deps",
                "status": "skipped" if skip_deps else "pending",
                "web_url": "",
                "duration": None,
            },
            {
                "id": "sonar_report",
                "label": "Extraction Sonar",
                "kind": "sonar_report",
                "status": "skipped" if skip_sonar_report else "pending",
                "web_url": "",
                "duration": None,
            },
            {
                "id": "mantis",
                "label": "Tickets GDA",
                "kind": "mantis",
                "status": "skipped" if skip_mantis else "pending",
                "web_url": "",
                "duration": None,
            },
            {
                "id": "summary",
                "label": "Synthèse RQL",
                "kind": "summary",
                "status": "skipped" if skip_summary else "pending",
                "web_url": "",
                "duration": None,
            },
            {
                "id": "deploy",
                "label": "Déploiement",
                "kind": "deploy",
                "status": "skipped" if skip_deploy else "pending",
                "web_url": "",
                "duration": None,
            },
        ]
    )
    return steps


def _gitlab_api_get(
    global_cfg: dict[str, Any],
    url: str,
    expect_json: bool = True,
) -> Any:
    api_token = (global_cfg.get("gitlab_api_token") or "").strip()
    if not api_token:
        raise RuntimeError("Token API GitLab requis pour consulter le statut des etapes.")
    insecure = bool(global_cfg.get("gitlab_insecure_tls", False))
    ssl_ctx = ssl._create_unverified_context() if insecure else None
    req = urllib.request.Request(
        url,
        headers={
            "PRIVATE-TOKEN": api_token,
            "Accept": "application/json" if expect_json else "text/plain",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl_ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if expect_json else raw
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GitLab API HTTP {exc.code} : {err_body}") from exc


def _parse_sonar_job_trace(
    trace_text: str,
    server_ids: list[str],
    job_status: str,
) -> dict[str, str]:
    """
    Determine le statut par instance Sonar a partir de la trace du job sonar_job.
    Supporte les marqueurs [SONAR_STEP:START|SUCCESS|FAILED:<id>] ainsi que le format
    historique 'Analyse SonarQube pour ... -> <id> ('.
    """
    started_order: list[str] = []
    explicit_status: dict[str, str] = {}

    for line in trace_text.splitlines():
        m_mark = re.search(r"\[SONAR_STEP:(START|SUCCESS|FAILED):([^\]]+)\]", line)
        if m_mark:
            kind, sid = m_mark.group(1), m_mark.group(2).strip()
            if kind == "START":
                if sid not in started_order:
                    started_order.append(sid)
            elif kind == "SUCCESS":
                explicit_status[sid] = "success"
            elif kind == "FAILED":
                explicit_status[sid] = "failed"
            continue

        m_legacy = re.search(r"Analyse SonarQube pour .*?->\s*([^\s(]+)", line)
        if m_legacy:
            sid = m_legacy.group(1).strip()
            if sid not in started_order:
                started_order.append(sid)

    statuses: dict[str, str] = {}
    last_started = started_order[-1] if started_order else None

    for sid in server_ids:
        if sid in explicit_status:
            statuses[sid] = explicit_status[sid]
        elif sid in started_order:
            if sid != last_started:
                statuses[sid] = "success"
            elif job_status == "success":
                statuses[sid] = "success"
            elif job_status == "failed":
                statuses[sid] = "failed"
            elif job_status == "canceled":
                statuses[sid] = "canceled"
            else:
                statuses[sid] = "running"
        else:
            if job_status == "success":
                statuses[sid] = "success"
            elif job_status in ("failed", "canceled", "skipped"):
                statuses[sid] = "skipped"
            else:
                statuses[sid] = "pending"

    return statuses


def _normalize_gitlab_status(raw: str | None) -> str:
    s = (raw or "pending").strip().lower()
    if s in ("created", "waiting_for_resource", "preparing", "scheduled"):
        return "pending"
    return s


def fetch_gitlab_pipeline_status(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    pipeline_id: int | str,
    pipeline_mode: str = "full",
    sonar_servers: list[dict[str, Any]] | None = None,
    ci_project_path: str | None = None,
) -> dict[str, Any]:
    """
    Interroge l'API GitLab pour recuperer l'avancement detaille :
      - Build (build_job / build)
      - JaCoCo (jacoco_job / jacoco)
      - Sonar pour chaque instance ciblee (via jobs dedies ou trace de sonar_job)
    """
    gitlab_url = (global_cfg.get("gitlab_url") or "").rstrip("/")
    resolved_ci_path, _, _ = resolve_ci_project_target(global_cfg, project)
    project_ref_id = (ci_project_path or resolved_ci_path or "").strip()
    servers = sonar_servers or resolve_project_sonar_servers(global_cfg, project)
    steps = build_initial_pipeline_steps(pipeline_mode, servers)

    if not gitlab_url or not project_ref_id:
        return {
            "available": False,
            "pipeline_id": pipeline_id,
            "status": "unknown",
            "steps": steps,
            "error": "gitlab_url ou gitlab_project_path manquant.",
            "finished": True,
            "updated_at": utc_now_iso(),
        }

    if not (global_cfg.get("gitlab_api_token") or "").strip():
        return {
            "available": False,
            "pipeline_id": pipeline_id,
            "status": "unknown",
            "steps": steps,
            "error": "Renseignez le Token API GitLab dans les parametres globaux pour suivre les etapes en direct.",
            "finished": True,
            "updated_at": utc_now_iso(),
        }

    encoded_project = urllib.parse.quote(project_ref_id, safe="")
    pipe_url = f"{gitlab_url}/api/v4/projects/{encoded_project}/pipelines/{pipeline_id}"
    jobs_url = f"{gitlab_url}/api/v4/projects/{encoded_project}/pipelines/{pipeline_id}/jobs?per_page=100"

    pipe_data = _gitlab_api_get(global_cfg, pipe_url, expect_json=True)
    jobs_data = _gitlab_api_get(global_cfg, jobs_url, expect_json=True)
    if not isinstance(jobs_data, list):
        jobs_data = []

    # Conserver le dernier job par nom (en cas de retry dans GitLab)
    jobs_by_name: dict[str, dict[str, Any]] = {}
    for j in sorted(jobs_data, key=lambda x: int(x.get("id") or 0)):
        jname = str(j.get("name") or "").lower()
        if jname:
            jobs_by_name[jname] = j

    def find_job(names: tuple[str, ...], stage_fallback: str | None = None) -> dict[str, Any] | None:
        for n in names:
            if n in jobs_by_name:
                return jobs_by_name[n]
        if stage_fallback:
            for j in jobs_by_name.values():
                if str(j.get("stage") or "").lower() == stage_fallback:
                    return j
        return None

    # 0. Import ZE
    import_step = next((st for st in steps if st.get("kind") == "import"), None)
    import_job = find_job(("import_dump_job", "import"), stage_fallback="import")
    if import_step and import_job:
        import_step["status"] = _normalize_gitlab_status(import_job.get("status"))
        import_step["web_url"] = import_job.get("web_url") or ""
        import_step["duration"] = import_job.get("duration")
    elif import_step and jobs_by_name:
        import_step["status"] = "skipped"

    # 1. Build
    build_step = next((st for st in steps if st.get("kind") == "build"), None)
    build_job = find_job(("build_job", "build"), stage_fallback="build")
    if build_step and build_job:
        build_step["status"] = _normalize_gitlab_status(build_job.get("status"))
        build_step["web_url"] = build_job.get("web_url") or ""
        build_step["duration"] = build_job.get("duration")
    elif build_step and jobs_by_name:
        build_step["status"] = "skipped"

    # 2. JaCoCo
    jacoco_step = next((st for st in steps if st.get("kind") == "jacoco"), None)
    jacoco_job = find_job(("jacoco_job", "jacoco"), stage_fallback="test")
    if jacoco_step and jacoco_job:
        jacoco_step["status"] = _normalize_gitlab_status(jacoco_job.get("status"))
        jacoco_step["web_url"] = jacoco_job.get("web_url") or ""
        jacoco_step["duration"] = jacoco_job.get("duration")
    elif jacoco_step and jobs_by_name:
        jacoco_step["status"] = "skipped"

    # 3. Sonar (pour chaque instance)
    sonar_steps = [st for st in steps if st.get("kind") == "sonar"]
    shared_sonar_job = find_job(("sonar_job", "sonar"), stage_fallback="quality")

    # Verifier s'il existe des jobs dedies par instance (ex: sonar_prod)
    unmatched_steps: list[dict[str, Any]] = []
    for st in sonar_steps:
        sid = str(st.get("server_id") or "").lower()
        dedicated = None
        if sid:
            for jname, j in jobs_by_name.items():
                if "sonar" in jname and sid in jname and jname not in ("sonar_vulnerabilities_job", "sonar_vulnerabilities_report"):
                    dedicated = j
                    break
        if dedicated:
            st["status"] = _normalize_gitlab_status(dedicated.get("status"))
            st["web_url"] = dedicated.get("web_url") or ""
            st["duration"] = dedicated.get("duration")
        else:
            unmatched_steps.append(st)

    if unmatched_steps and shared_sonar_job:
        sj_status = _normalize_gitlab_status(shared_sonar_job.get("status"))
        sj_url = shared_sonar_job.get("web_url") or ""
        sj_dur = shared_sonar_job.get("duration")
        sj_id = shared_sonar_job.get("id")

        if sj_status in ("running", "failed", "canceled") and sj_id:
            try:
                trace_url = f"{gitlab_url}/api/v4/projects/{encoded_project}/jobs/{sj_id}/trace"
                trace_text = _gitlab_api_get(global_cfg, trace_url, expect_json=False)
                per_srv = _parse_sonar_job_trace(
                    trace_text,
                    [str(st.get("server_id") or "") for st in unmatched_steps],
                    sj_status,
                )
                for st in unmatched_steps:
                    sid = str(st.get("server_id") or "")
                    st["status"] = per_srv.get(sid, sj_status)
                    st["web_url"] = sj_url
                    st["duration"] = sj_dur
            except Exception:
                for st in unmatched_steps:
                    st["status"] = sj_status
                    st["web_url"] = sj_url
                    st["duration"] = sj_dur
        else:
            for st in unmatched_steps:
                st["status"] = sj_status
                st["web_url"] = sj_url
                st["duration"] = sj_dur

    # 4. Etapes post-Sonar (Diff Git, Audit IA, Extraction Sonar, Tickets GDA)
    post_mapping = (
        ("diff", ("diff_report_job", "diff_report")),
        ("ai_audit", ("ai_diff_audit_job", "ai_diff_audit")),
        ("deps", ("deps_report_job", "deps_report")),
        ("sonar_report", ("sonar_vulnerabilities_job", "sonar_vulnerabilities_report")),
        ("mantis", ("mantis_tickets_job", "mantis_tickets")),
        ("summary", ("rql_summary_job", "rql_summary")),
        ("deploy", ("deploy_app_job", "deploy_app")),
    )
    for kind, names in post_mapping:
        step_obj = next((st for st in steps if st.get("kind") == kind), None)
        job_obj = find_job(names)
        if step_obj and job_obj:
            step_obj["status"] = _normalize_gitlab_status(job_obj.get("status"))
            step_obj["web_url"] = job_obj.get("web_url") or ""
            step_obj["duration"] = job_obj.get("duration")
        elif step_obj and jobs_by_name:
            step_obj["status"] = "skipped"

    if unmatched_steps and not shared_sonar_job and jobs_by_name:
        for st in unmatched_steps:
            st["status"] = "skipped"

    pipe_status = _normalize_gitlab_status(pipe_data.get("status"))
    return {
        "available": True,
        "pipeline_id": pipe_data.get("id", pipeline_id),
        "status": pipe_status,
        "web_url": pipe_data.get("web_url") or "",
        "steps": steps,
        "error": "",
        "finished": pipe_status in PIPELINE_TERMINAL_STATUSES,
        "updated_at": utc_now_iso(),
    }


def fetch_gitlab_pipeline_artifacts(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    pipeline_id: int | str,
    ci_project_path: str | None = None,
) -> list[dict[str, Any]]:
    """
    Liste les jobs du pipeline disposant d'artifacts telechargeables sur GitLab.
    """
    gitlab_url = (global_cfg.get("gitlab_url") or "").rstrip("/")
    resolved_ci_path, _, _ = resolve_ci_project_target(global_cfg, project)
    project_ref_id = (ci_project_path or resolved_ci_path or "").strip()
    if not gitlab_url or not project_ref_id:
        return []
    encoded_project = urllib.parse.quote(project_ref_id, safe="")
    jobs_url = f"{gitlab_url}/api/v4/projects/{encoded_project}/pipelines/{pipeline_id}/jobs?per_page=100"
    jobs_data = _gitlab_api_get(global_cfg, jobs_url, expect_json=True)
    if not isinstance(jobs_data, list):
        return []

    # Garder le dernier job par nom ayant un artifacts_file
    latest_by_name: dict[str, dict[str, Any]] = {}
    for j in sorted(jobs_data, key=lambda x: int(x.get("id") or 0)):
        af = j.get("artifacts_file")
        if af and af.get("filename"):
            latest_by_name[str(j.get("name") or j.get("id"))] = {
                "job_id": j.get("id"),
                "name": str(j.get("name") or ""),
                "stage": str(j.get("stage") or ""),
                "status": _normalize_gitlab_status(j.get("status")),
                "filename": af.get("filename"),
                "size": af.get("size") or 0,
                "web_url": j.get("web_url") or "",
            }
    return list(latest_by_name.values())


def download_gitlab_job_artifact_zip(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    job_id: int | str,
    ci_project_path: str | None = None,
) -> bytes:
    gitlab_url = (global_cfg.get("gitlab_url") or "").rstrip("/")
    api_token = (global_cfg.get("gitlab_api_token") or "").strip()
    resolved_ci_path, _, _ = resolve_ci_project_target(global_cfg, project)
    project_ref_id = (ci_project_path or resolved_ci_path or "").strip()
    if not gitlab_url or not project_ref_id or not api_token:
        raise RuntimeError("Configuration GitLab (URL, projet CI, token API) requise pour telecharger les artifacts.")
    encoded_project = urllib.parse.quote(project_ref_id, safe="")
    url = f"{gitlab_url}/api/v4/projects/{encoded_project}/jobs/{job_id}/artifacts"
    insecure = bool(global_cfg.get("gitlab_insecure_tls", False))
    ssl_ctx = ssl._create_unverified_context() if insecure else None
    req = urllib.request.Request(url, headers={"PRIVATE-TOKEN": api_token})
    with urllib.request.urlopen(req, timeout=60, context=ssl_ctx) as resp:
        return resp.read()


def download_gitlab_pipeline_artifacts_bundle(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    pipeline_id: int | str,
    ci_project_path: str | None = None,
) -> tuple[bytes, int]:
    """
    Telecharge et fusionne tous les artifacts du pipeline (diff, audit IA, vulnerabilites, GDA)
    dans une unique archive .zip organisee par nom de job.
    Retourne (zip_bytes, nb_fichiers).
    """
    jobs = fetch_gitlab_pipeline_artifacts(global_cfg, project, pipeline_id, ci_project_path=ci_project_path)
    if not jobs:
        raise RuntimeError(f"Aucun artifact disponible pour le pipeline #{pipeline_id}.")

    out_buf = io.BytesIO()
    file_count = 0
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        for job in jobs:
            try:
                raw_zip = download_gitlab_job_artifact_zip(
                    global_cfg, project, job["job_id"], ci_project_path=ci_project_path
                )
            except Exception:
                continue
            prefix = re.sub(r"[^A-Za-z0-9_.\-]+", "_", job["name"] or f"job_{job['job_id']}")
            with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as in_zf:
                for info in in_zf.infolist():
                    if info.is_dir():
                        continue
                    arc_name = f"{prefix}/{info.filename.lstrip('/')}"
                    out_zf.writestr(arc_name, in_zf.read(info.filename))
                    file_count += 1

    if file_count == 0:
        raise RuntimeError(f"Impossible de recuperer les artifacts du pipeline #{pipeline_id}.")
    return out_buf.getvalue(), file_count


def record_pipeline_history_entry(
    proj_state: dict[str, Any],
    entry: dict[str, Any],
    max_items: int = 30,
) -> None:
    """Enregistre ou met a jour une execution de pipeline dans proj_state['pipeline_history']."""
    pid = entry.get("pipeline_id")
    if not pid:
        return
    history = list(proj_state.get("pipeline_history") or [])
    pid_str = str(pid)
    existing_idx = None
    for idx, item in enumerate(history):
        if str(item.get("pipeline_id")) == pid_str:
            existing_idx = idx
            break
    if existing_idx is not None:
        merged = dict(history[existing_idx])
        for k, v in entry.items():
            if v is not None and (v != "" or k in ("error", "steps")):
                merged[k] = v
        history[existing_idx] = merged
    else:
        history.insert(0, dict(entry))
    proj_state["pipeline_history"] = history[:max_items]


def sync_single_project(
    global_cfg: dict[str, Any],
    project: dict[str, Any],
    state: dict[str, Any],
    log_path: Path = DEFAULT_LOG_PATH,
    force: bool = False,
    dry_run: bool = False,
    dump_override: str | None = None,
    build_version_override: str | None = None,
    ref_override: str | None = None,
    sonar_version_override: str | None = None,
    sonar_key_override: str | None = None,
    sonar_server_ids_override: list[str] | str | None = None,
    pipeline_mode: str = "full",
    trigger_ci_override: bool | None = None,
    ze_env_path: Path = DEFAULT_ZE_ENV_PATH,
    all_dumps_cache: list[str] | None = None,
    progress_cb: ProgressCallback | None = None,
    sonar_project_date: str | None = None,
    steps: list[str] | None = None,
    maven_alias_override: str | None = None,
    skip_tests_override: bool | None = None,
    previous_version_override: str | None = None,
    deploy_vars: dict[str, str] | None = None,
) -> dict[str, Any]:
    proj_id = project["id"]
    proj_name = project.get("name", proj_id)
    ze_pattern = project.get("ze_pattern", "").strip()
    gitlab_repo_url = project.get("gitlab_repo_url", "").strip()

    proj_state = state["projects"].setdefault(proj_id, {})
    has_new_version = True

    if dump_override:
        latest_dump = dump_override.strip()
        append_log(log_path, "INFO", f"[{proj_name}] Livrable selectionne manuellement : {latest_dump}")
    else:
        if not ze_pattern:
            raise RuntimeError(f"[{proj_name}] Motif ZE (ze_pattern) manquant.")
        _emit(progress_cb, "Verification ZE / Sonar", 10, f"Comparaison Sonar vs ZE ({ze_pattern})...")
        append_log(log_path, "INFO", f"[{proj_name}] Verification des changements ({ze_pattern})...")
        version_check = check_project_versions(
            global_cfg,
            project,
            state=state,
            ze_env_path=ze_env_path,
            all_dumps_cache=all_dumps_cache,
            sonar_key_override=sonar_key_override,
            sonar_version_override=sonar_version_override,
            sonar_server_ids_override=sonar_server_ids_override,
        )
        ze_items = version_check.get("ze_dumps", [])
        if not ze_items:
            append_log(log_path, "INFO", f"[{proj_name}] Aucun dump correspondant trouve.")
            proj_state["last_checked_at"] = utc_now_iso()
            proj_state["last_status"] = "NO_FILE"
            _emit(progress_cb, "Termine", 100, "Aucun dump trouve.")
            return {"project_id": proj_id, "changed": False, "status": "NO_FILE"}

        has_new_version = bool(version_check.get("has_new_version"))
        latest_dump = version_check.get("suggested_dump") or ze_items[0]["path"]
        prev_dump = proj_state.get("last_dump_path")

        # En scan auto, ne jamais scanner une version < min_version ou <= a la derniere version deja presente sur Sonar
        if not has_new_version and (version_check.get("sonar", {}).get("configured") or version_check.get("min_version")):
            min_v = version_check.get("min_version") or ""
            sonar_last = version_check.get("sonar", {}).get("last_version") or ""
            reason = f"aucune version ZE eligible (min={min_v or '-'}, dernier Sonar={sonar_last or '-'})."
            append_log(log_path, "INFO", f"[{proj_name}] {reason}")
            proj_state["last_dump_path"] = latest_dump
            proj_state["last_checked_at"] = utc_now_iso()
            proj_state["last_status"] = "UP_TO_DATE"
            _emit(progress_cb, "Termine", 100, "Aucune version eligible au scan auto.")
            return {"project_id": proj_id, "changed": False, "status": "UP_TO_DATE", "dump": latest_dump}

        if not force and latest_dump == prev_dump:
            append_log(log_path, "INFO", f"[{proj_name}] Aucun changement (dernier dump : {latest_dump}).")
            proj_state["last_checked_at"] = utc_now_iso()
            proj_state["last_status"] = "UP_TO_DATE"
            _emit(progress_cb, "Termine", 100, "Aucun nouveau livrable.")
            return {"project_id": proj_id, "changed": False, "status": "UP_TO_DATE", "dump": latest_dump}

    append_log(log_path, "STEP", f"[{proj_name}] [ETAPE 1/4] Selection du livrable : {latest_dump}")

    # Garde-fou : ne jamais relancer le scan d'une version deja analysee dans SonarQube
    candidate_ver = (build_version_override or "").strip() or extract_version_from_ze_path(latest_dump)
    append_log(log_path, "STEP", f"[{proj_name}] [ETAPE 2/4] Verification doublon SonarQube pour la version '{candidate_ver}'...")
    _emit(progress_cb, "Étape 2/4 · Garde-fou Sonar", 25, f"Vérification Sonar pour {candidate_ver}...")
    sonar_guard = check_version_already_in_sonar(
        global_cfg,
        project,
        target_version=candidate_ver,
        dump_path=latest_dump,
        sonar_key_override=sonar_key_override,
        sonar_version_override=sonar_version_override,
        sonar_server_ids_override=sonar_server_ids_override,
    )
    if sonar_guard["already_analyzed"]:
        srv_names = ", ".join(sonar_guard["scanned_servers"])
        msg = (
            f"Version {sonar_guard['version'] or latest_dump} deja analysee dans SonarQube "
            f"({srv_names}, cle {sonar_guard['project_key']}) — relance bloquee."
        )
        append_log(log_path, "INFO", f"[{proj_name}] {msg}")
        proj_state["last_checked_at"] = utc_now_iso()
        proj_state["last_status"] = "ALREADY_ANALYZED"
        _emit(progress_cb, "Bloque (deja analyse)", 100, msg)
        if dump_override or force:
            raise RuntimeError(msg)
        return {
            "project_id": proj_id,
            "changed": False,
            "status": "ALREADY_ANALYZED",
            "dump": latest_dump,
            "message": msg,
        }

    # Si certains serveurs Sonar ont deja cette version, ne cibler que ceux qui ne l'ont pas encore
    if sonar_guard["scanned_server_ids"] and sonar_guard["missing_server_ids"]:
        append_log(
            log_path,
            "INFO",
            f"[{proj_name}] Version {sonar_guard['version']} deja presente sur "
            f"{', '.join(sonar_guard['scanned_servers'])} — envoi Sonar restreint a : "
            f"{', '.join(sonar_guard['missing_servers'])}.",
        )
        sonar_server_ids_override = sonar_guard["missing_server_ids"]
        sonar_version_override = None

    if dry_run:
        _emit(progress_cb, "Termine (Dry-run)", 100, f"Nouveau livrable detecte : {latest_dump}")
        return {
            "project_id": proj_id,
            "changed": True,
            "status": "DRY_RUN",
            "dump": latest_dump,
        }

    push_mode = global_cfg.get("push_mode", "gitlab_ci")
    zip_hash = ""
    detected_ref = extract_version_from_ze_path(latest_dump) or ""

    if push_mode == "gitlab_ci":
        _emit(progress_cb, "Étape 3/4 · Délégation GitLab CI", 55, "Import ZE délégué au pipeline GitLab CI...")
        append_log(
            log_path,
            "STEP",
            f"[{proj_name}] [ETAPE 3/4] Mode push gitlab_ci : import ZE delegue au pipeline ({latest_dump}).",
        )
    else:
        with tempfile.TemporaryDirectory(prefix=f"ze_{proj_id}_") as tmp_dir:
            _emit(progress_cb, "Étape 3/4 · Téléchargement ZE", 35, f"Récupération de {posixpath.basename(latest_dump)}...")
            append_log(log_path, "STEP", f"[{proj_name}] [ETAPE 3/4] Telechargement du dump ZE : {latest_dump}")
            local_zip = download_ze_dump(global_cfg, latest_dump, Path(tmp_dir), ze_env_path=ze_env_path)
            size_mb = local_zip.stat().st_size / (1024 * 1024)
            zip_hash = sha256_file(local_zip)
            append_log(log_path, "INFO", f"[{proj_name}] Archive telechargee ({size_mb:.2f} Mo, SHA256={zip_hash[:12]}...).")

            _emit(progress_cb, "Étape 3/4 · Inspection Git", 48, "Lecture des branches et tags du dépôt...")
            refs = extract_all_refs_from_zip(local_zip)
            proj_state["known_git_tags"] = refs["tags"][:30]
            proj_state["known_git_branches"] = refs["branches"][:20]
            append_log(
                log_path,
                "INFO",
                f"[{proj_name}] Inspection archive : {len(refs['tags'])} tag(s), {len(refs['branches'])} branche(s).",
            )

            if not force and not dump_override and zip_hash == proj_state.get("last_dump_sha256"):
                append_log(
                    log_path,
                    "INFO",
                    f"[{proj_name}] Contenu identique (SHA256 {zip_hash[:12]}...), push ignore.",
                )
                proj_state["last_dump_path"] = latest_dump
                proj_state["last_checked_at"] = utc_now_iso()
                proj_state["last_status"] = "UP_TO_DATE"
                _emit(progress_cb, "Termine", 100, "Archive identique (SHA256 inchange).")
                return {"project_id": proj_id, "changed": False, "status": "UP_TO_DATE", "dump": latest_dump}

            detected_ref = (
                detected_ref
                or extract_latest_ref_from_zip(local_zip)
                or ""
            )

            _emit(progress_cb, "Push vers GitLab", 65, f"Envoi vers GitLab ({push_mode})...")
            append_log(log_path, "INFO", f"[{proj_name}] Push vers GitLab ({push_mode})...")
            if push_mode == "local_git":
                push_zip_via_local_git(local_zip, gitlab_repo_url, global_cfg=global_cfg, project=project)
            else:
                push_zip_via_remote_ssh(global_cfg, local_zip, gitlab_repo_url)

    proj_state["last_dump_path"] = latest_dump
    if zip_hash:
        proj_state["last_dump_sha256"] = zip_hash
    proj_state["last_detected_ref"] = detected_ref
    proj_state["last_sync_at"] = utc_now_iso()
    proj_state["last_checked_at"] = utc_now_iso()
    proj_state["last_status"] = "SYNCED"
    proj_state["last_error"] = ""

    should_trigger = (
        True
        if push_mode == "gitlab_ci"
        else (project.get("auto_trigger_ci", False) if trigger_ci_override is None else trigger_ci_override)
    )
    pipeline_info = None
    if should_trigger:
        try:
            ver_to_build = (
                build_version_override
                or detected_ref
                or project.get("build_version")
                or project.get("default_ref")
                or "main"
            )
            ref_to_use = (
                ref_override
                or project.get("default_ref")
                or ver_to_build
                or "main"
            )
            _emit(
                progress_cb,
                "Étape 4/4 · Déclenchement GitLab CI",
                85,
                f"Lancement Build + Sonar (version={ver_to_build}, ref={ref_to_use})...",
            )
            append_log(
                log_path,
                "STEP",
                f"[{proj_name}] [ETAPE 4/4] Declenchement GitLab CI (mode={pipeline_mode}, ref={ref_to_use}, "
                f"version={ver_to_build}, serveurs={sonar_server_ids_override or 'projet'})...",
            )
            eff_prev_for_diff = (previous_version_override or "").strip() or resolve_previous_sonar_version(
                proj_state, ver_to_build or ref_to_use or ""
            )
            pipeline_info = trigger_gitlab_pipeline(
                global_cfg,
                project,
                ref_override=ref_to_use,
                version_override=ver_to_build,
                sonar_version_override=sonar_version_override,
                sonar_key_override=sonar_key_override,
                sonar_server_ids_override=sonar_server_ids_override,
                pipeline_mode=pipeline_mode,
                ze_dump_path=latest_dump if push_mode == "gitlab_ci" else None,
                sonar_project_date=sonar_project_date,
                steps=steps,
                maven_alias_override=maven_alias_override,
                skip_tests_override=skip_tests_override,
                previous_version_override=eff_prev_for_diff or None,
            )
            resolved_servers = resolve_project_sonar_servers(
                global_cfg,
                project,
                server_ids_override=sonar_server_ids_override or sonar_version_override,
            )
            ci_proj_used, _, _ = resolve_ci_project_target(global_cfg, project)
            proj_state["last_pipeline_id"] = pipeline_info.get("id")
            proj_state["last_pipeline_url"] = pipeline_info.get("web_url", "")
            proj_state["last_pipeline_at"] = utc_now_iso()
            proj_state["last_pipeline_ci_project"] = ci_proj_used
            proj_state["last_pipeline_mode"] = pipeline_mode
            proj_state["last_pipeline_version"] = ver_to_build or ref_to_use or ""
            proj_state["last_pipeline_status"] = _normalize_gitlab_status(pipeline_info.get("status"))
            proj_state["last_pipeline_sonar_servers"] = [
                {"id": s["id"], "name": s.get("name") or s["id"], "url": s.get("url", "")}
                for s in resolved_servers
            ]
            proj_state["last_pipeline_steps"] = build_initial_pipeline_steps(pipeline_mode, resolved_servers)
            record_pipeline_history_entry(
                proj_state,
                {
                    "pipeline_id": pipeline_info.get("id"),
                    "web_url": pipeline_info.get("web_url", ""),
                    "version": ver_to_build or ref_to_use or "",
                    "ref": ref_to_use or ver_to_build or "",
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
            proj_state["last_status"] = "SYNCED_AND_TRIGGERED"
            append_log(
                log_path,
                "INFO",
                f"[{proj_name}] Pipeline declenche : {pipeline_info.get('web_url', pipeline_info.get('id'))}",
            )
        except Exception as exc:
            proj_state["last_error"] = f"Push OK, erreur trigger CI : {exc}"
            proj_state["last_status"] = "CI_TRIGGER_ERROR"
            append_log(log_path, "ERROR", f"[{proj_name}] {proj_state['last_error']}")

    _emit(progress_cb, "Termine", 100, f"Statut final : {proj_state['last_status']}")
    return {
        "project_id": proj_id,
        "changed": True,
        "status": proj_state["last_status"],
        "dump": latest_dump,
        "detected_ref": detected_ref,
        "pipeline": pipeline_info,
    }


def sync_all_projects(
    config_path: Path = DEFAULT_CONFIG_PATH,
    state_path: Path = DEFAULT_STATE_PATH,
    log_path: Path = DEFAULT_LOG_PATH,
    only_project_id: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    ze_env_path: Path = DEFAULT_ZE_ENV_PATH,
    progress_cb: Callable[[str, str, int, str], None] | None = None,
) -> list[dict[str, Any]]:
    cfg = load_config(config_path)
    state = load_state(state_path)
    global_cfg = cfg["global"]
    results: list[dict[str, Any]] = []

    targets = [
        p for p in cfg.get("projects", [])
        if (only_project_id and p.get("id") == only_project_id)
        or (not only_project_id and p.get("enabled", True))
    ]

    # Cache ZE unique pour tout le lot (evite N connexions SFTP)
    all_dumps_cache: list[str] | None = None
    if len(targets) > 1 and any(p.get("ze_pattern") for p in targets):
        try:
            all_dumps_cache = list_ze_dumps(global_cfg, pattern=None, ze_env_path=ze_env_path)
        except Exception:
            all_dumps_cache = None

    for proj in targets:
        pid = proj.get("id", "unknown")
        cb: ProgressCallback | None = None
        if progress_cb:
            cb = lambda step, pct, detail, _pid=pid: progress_cb(_pid, step, pct, detail)
        try:
            res = sync_single_project(
                global_cfg,
                proj,
                state,
                log_path=log_path,
                force=force,
                dry_run=dry_run,
                ze_env_path=ze_env_path,
                all_dumps_cache=all_dumps_cache,
                progress_cb=cb,
            )
            results.append(res)
        except Exception as exc:
            proj_state = state["projects"].setdefault(pid, {})
            proj_state["last_checked_at"] = utc_now_iso()
            proj_state["last_status"] = "ERROR"
            proj_state["last_error"] = str(exc)
            append_log(log_path, "ERROR", f"[{proj.get('name', pid)}] {exc}")
            if cb:
                cb("Erreur", 100, str(exc))
            results.append({"project_id": pid, "changed": False, "status": "ERROR", "error": str(exc)})

    if not dry_run:
        save_state(state, state_path)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Synchronise les projets TMA (ZE -> GitLab -> CI).")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--ze-env", default=str(DEFAULT_ZE_ENV_PATH))
    parser.add_argument("--state", default=str(DEFAULT_STATE_PATH))
    parser.add_argument("--log", default=str(DEFAULT_LOG_PATH))
    parser.add_argument("--project", help="ID d'un projet specifique a synchroniser")
    parser.add_argument("--force", action="store_true", help="Force le re-telechargement et le push")
    parser.add_argument("--dry-run", action="store_true", help="Detecte les changements sans pousser")
    args = parser.parse_args()

    results = sync_all_projects(
        config_path=Path(args.config),
        state_path=Path(args.state),
        log_path=Path(args.log),
        only_project_id=args.project,
        force=args.force,
        dry_run=args.dry_run,
        ze_env_path=Path(args.ze_env),
    )
    print(json.dumps(results, indent=2, ensure_ascii=False))
    has_err = any(r.get("status") in ("ERROR", "CI_TRIGGER_ERROR") for r in results)
    return 1 if has_err else 0


if __name__ == "__main__":
    raise SystemExit(main())
