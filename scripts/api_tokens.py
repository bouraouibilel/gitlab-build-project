#!/usr/bin/env python3
"""
Gestionnaire de tokens API par role pour TMA Sync.
Zero dependance externe (bibliotheque standard Python 3).

Roles supportes :
  - builder : actions de build/sync, ajout/modification de projets, lecture de statut
  - admin   : acces complet (configuration globale, deploiement, suppression, gestion des tokens)

Seule l'empreinte SHA-256 du token est stockee dans config/api-tokens.json.
Le token brut n'est retourne qu'une seule fois lors de sa creation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_TOKENS_PATH = ROOT_DIR / "config" / "api-tokens.json"

VALID_ROLES = ("builder", "admin")
ROLE_RANK = {"builder": 1, "admin": 2}
ROLE_PREFIX = {"builder": "tma_bld_", "admin": "tma_adm_"}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _load_raw(path: Path = DEFAULT_TOKENS_PATH) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    tokens = data.get("tokens") if isinstance(data, dict) else None
    return tokens if isinstance(tokens, list) else []


def _save_raw(tokens: list[dict[str, Any]], path: Path = DEFAULT_TOKENS_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps({"tokens": tokens}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def sanitize_token_for_ui(item: dict[str, Any]) -> dict[str, Any]:
    expires_at = str(item.get("expires_at") or "")
    expired = False
    if expires_at:
        try:
            exp_dt = datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            expired = utc_now() >= exp_dt
        except ValueError:
            expired = False
    return {
        "id": item.get("id", ""),
        "name": item.get("name", ""),
        "role": item.get("role", "builder"),
        "prefix": item.get("prefix", ""),
        "enabled": bool(item.get("enabled", True)),
        "expired": expired,
        "created_at": item.get("created_at", ""),
        "last_used_at": item.get("last_used_at", ""),
        "expires_at": expires_at,
    }


def list_tokens(path: Path = DEFAULT_TOKENS_PATH) -> list[dict[str, Any]]:
    return [sanitize_token_for_ui(t) for t in _load_raw(path)]


def create_token(
    name: str,
    role: str = "builder",
    expires_days: int | None = None,
    path: Path = DEFAULT_TOKENS_PATH,
) -> tuple[str, dict[str, Any]]:
    clean_name = (name or "").strip()
    if not clean_name:
        raise ValueError("Le nom du token est obligatoire.")
    clean_role = (role or "builder").strip().lower()
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Role invalide : '{role}'. Roles autorises : {', '.join(VALID_ROLES)}.")

    expires_at = ""
    if expires_days is not None and int(expires_days) > 0:
        exp_dt = utc_now() + timedelta(days=int(expires_days))
        expires_at = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    prefix_tag = ROLE_PREFIX[clean_role]
    raw_token = prefix_tag + secrets.token_urlsafe(30)
    display_prefix = raw_token[: len(prefix_tag) + 6] + "..."

    record = {
        "id": uuid.uuid4().hex[:12],
        "name": clean_name,
        "role": clean_role,
        "prefix": display_prefix,
        "token_hash": hash_token(raw_token),
        "enabled": True,
        "created_at": utc_now_iso(),
        "last_used_at": "",
        "expires_at": expires_at,
    }
    tokens = _load_raw(path)
    tokens.insert(0, record)
    _save_raw(tokens, path)
    return raw_token, sanitize_token_for_ui(record)


def update_token(
    token_id: str,
    enabled: bool | None = None,
    name: str | None = None,
    path: Path = DEFAULT_TOKENS_PATH,
) -> dict[str, Any] | None:
    tokens = _load_raw(path)
    for idx, t in enumerate(tokens):
        if str(t.get("id")) == token_id:
            if enabled is not None:
                t["enabled"] = bool(enabled)
            if name is not None and name.strip():
                t["name"] = name.strip()
            tokens[idx] = t
            _save_raw(tokens, path)
            return sanitize_token_for_ui(t)
    return None


def delete_token(token_id: str, path: Path = DEFAULT_TOKENS_PATH) -> bool:
    tokens = _load_raw(path)
    after = [t for t in tokens if str(t.get("id")) != token_id]
    if len(after) == len(tokens):
        return False
    _save_raw(after, path)
    return True


def verify_token(
    raw_token: str,
    path: Path = DEFAULT_TOKENS_PATH,
    touch_last_used: bool = True,
) -> dict[str, Any] | None:
    candidate = (raw_token or "").strip()
    if not candidate:
        return None
    cand_hash = hash_token(candidate)
    tokens = _load_raw(path)
    matched_idx = -1
    for idx, t in enumerate(tokens):
        stored_hash = str(t.get("token_hash") or "")
        if stored_hash and hmac.compare_digest(cand_hash, stored_hash):
            matched_idx = idx
            break
    if matched_idx < 0:
        return None
    rec = tokens[matched_idx]
    if not rec.get("enabled", True):
        return None
    exp_raw = str(rec.get("expires_at") or "")
    if exp_raw:
        try:
            exp_dt = datetime.strptime(exp_raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if utc_now() >= exp_dt:
                return None
        except ValueError:
            return None
    if touch_last_used:
        rec["last_used_at"] = utc_now_iso()
        tokens[matched_idx] = rec
        try:
            _save_raw(tokens, path)
        except OSError:
            pass
    return sanitize_token_for_ui(rec)


def role_satisfies(actual_role: str, required_role: str) -> bool:
    return ROLE_RANK.get(actual_role, 0) >= ROLE_RANK.get(required_role, 99)
