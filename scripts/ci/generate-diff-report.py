#!/usr/bin/env python3
"""
Genere un rapport de diff de code (HTML, Markdown, JSON) entre la livraison TMA
courante et la reference precedente (tag precedent, CI_COMMIT_BEFORE_SHA ou HEAD~1).
Sans dependance externe (Python 3 standard library uniquement).
"""

import argparse
import html
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

ZERO_SHA = "0000000000000000000000000000000000000000"


def run_git(args: List[str], check: bool = True) -> str:
    result = subprocess.run(
        ["git", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def resolve_base_ref(explicit_base: Optional[str], target: str) -> Optional[str]:
    if explicit_base:
        return explicit_base

    # 1. Variable GitLab CI du commit precedent sur la branche
    before_sha = os.environ.get("CI_COMMIT_BEFORE_SHA", "")
    if before_sha and before_sha != ZERO_SHA:
        try:
            run_git(["cat-file", "-e", f"{before_sha}^{{commit}}"])
            return before_sha
        except RuntimeError:
            pass

    # 2. Tag precedent atteignable depuis HEAD^
    try:
        prev_tag = run_git(["describe", "--tags", "--abbrev=0", f"{target}^"])
        if prev_tag:
            return prev_tag
    except RuntimeError:
        pass

    # 3. Fallback sur le commit parent
    try:
        parent = run_git(["rev-parse", f"{target}^"])
        if parent:
            return parent
    except RuntimeError:
        pass

    return None


def parse_name_status(raw: str) -> List[dict]:
    files = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status_code = parts[0]
        if status_code.startswith("R") and len(parts) >= 3:
            files.append({"status": "RENAMED", "old_path": parts[1], "path": parts[2]})
        elif len(parts) >= 2:
            mapping = {
                "A": "ADDED",
                "M": "MODIFIED",
                "D": "DELETED",
                "T": "TYPE_CHANGED",
                "C": "COPIED",
            }
            files.append(
                {
                    "status": mapping.get(status_code[0], status_code),
                    "path": parts[1],
                }
            )
    return files


def parse_numstat(raw: str) -> Dict[str, dict]:
    stats = {}
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            added, deleted, path = parts[0], parts[1], parts[-1]
            stats[path] = {
                "added": int(added) if added.isdigit() else 0,
                "deleted": int(deleted) if deleted.isdigit() else 0,
                "binary": not (added.isdigit() and deleted.isdigit()),
            }
    return stats


def build_markdown(report: dict) -> str:
    lines = [
        "# Rapport de Diff de Code (Livraison TMA)",
        "",
        f"- **Date de generation** : {report['generated_at']}",
        f"- **Reference de base** : `{report['base_ref']}` (`{report['base_sha'][:10]}`)",
        f"- **Reference cible** : `{report['target_ref']}` (`{report['target_sha'][:10]}`)",
        f"- **Commits inclus** : {len(report['commits'])}",
        f"- **Fichiers impactes** : {report['summary']['files_changed']} "
        f"(+{report['summary']['insertions']} / -{report['summary']['deletions']})",
        "",
        "## Commits entre les deux versions",
        "",
    ]
    if report["commits"]:
        for c in report["commits"]:
            lines.append(f"- `{c['sha'][:8]}` ({c['date']}) **{c['author']}** : {c['subject']}")
    else:
        lines.append("_Aucun nouveau commit detecte._")

    lines.extend(["", "## Fichiers modifies", "", "| Statut | Fichier | +Lignes | -Lignes |", "|---|---|---|---|"])
    for f in report["files"]:
        lines.append(
            f"| {f['status']} | `{f['path']}` | +{f['added']} | -{f['deleted']} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_diff_html(patch_text: str, max_lines: int) -> str:
    out = []
    patch_lines = patch_text.splitlines()
    truncated = len(patch_lines) > max_lines
    for line in patch_lines[:max_lines]:
        esc = html.escape(line)
        if line.startswith("+++") or line.startswith("---"):
            cls = "diff-meta"
        elif line.startswith("@@"):
            cls = "diff-hunk"
        elif line.startswith("+"):
            cls = "diff-add"
        elif line.startswith("-"):
            cls = "diff-del"
        elif line.startswith("diff --git"):
            cls = "diff-file"
        else:
            cls = "diff-ctx"
        out.append(f'<div class="{cls}">{esc}</div>')
    if truncated:
        out.append(
            f'<div class="diff-meta">... Diff tronque a {max_lines} lignes '
            f"(total : {len(patch_lines)} lignes).</div>"
        )
    return "\n".join(out)


def build_html(report: dict, patch_text: str, max_patch_lines: int) -> str:
    file_rows = []
    for f in report["files"]:
        badge_cls = f"badge-{f['status'].lower()}"
        file_rows.append(
            f"<tr>"
            f"<td><span class='badge {badge_cls}'>{html.escape(f['status'])}</span></td>"
            f"<td><code>{html.escape(f['path'])}</code></td>"
            f"<td class='num add'>+{f['added']}</td>"
            f"<td class='num del'>-{f['deleted']}</td>"
            f"</tr>"
        )

    commit_items = "".join(
        f"<li><code>{html.escape(c['sha'][:8])}</code> "
        f"<span class='muted'>({html.escape(c['date'])})</span> "
        f"<strong>{html.escape(c['author'])}</strong> — {html.escape(c['subject'])}</li>"
        for c in report["commits"]
    )

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport de Diff de Code - TMA</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; color: #1f2937; background: #f9fafb; }}
  h1, h2 {{ color: #111827; }}
  .cards {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 20px; }}
  .card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px 18px; min-width: 160px; }}
  .card .label {{ font-size: 12px; color: #6b7280; text-transform: uppercase; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; margin-bottom: 24px; }}
  th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #e5e7eb; font-size: 13px; }}
  th {{ background: #f3f4f6; }}
  .num {{ text-align: right; font-family: monospace; }}
  .add {{ color: #15803d; }}
  .del {{ color: #b91c1c; }}
  .muted {{ color: #6b7280; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge-added {{ background: #dcfce7; color: #166534; }}
  .badge-modified {{ background: #dbeafe; color: #1e40af; }}
  .badge-deleted {{ background: #fee2e2; color: #991b1b; }}
  .badge-renamed {{ background: #fef3c7; color: #92400e; }}
  .diff-box {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px; font-family: Consolas, monospace; font-size: 12px; overflow-x: auto; white-space: pre; }}
  .diff-file {{ background: #e5e7eb; font-weight: 700; padding: 4px 6px; margin-top: 10px; }}
  .diff-hunk {{ background: #eff6ff; color: #1d4ed8; }}
  .diff-add {{ background: #ecfdf5; color: #065f46; }}
  .diff-del {{ background: #fef2f2; color: #991b1b; }}
  .diff-meta {{ color: #6b7280; }}
</style>
</head>
<body>
  <h1>Rapport de Diff de Code (Livraison TMA)</h1>
  <p class="muted">Genere le {html.escape(report['generated_at'])} — Comparaison <code>{html.escape(report['base_ref'])}</code> &rarr; <code>{html.escape(report['target_ref'])}</code></p>

  <div class="cards">
    <div class="card"><div class="label">Fichiers impactes</div><div class="val">{report['summary']['files_changed']}</div></div>
    <div class="card"><div class="label">Ajouts</div><div class="val add">+{report['summary']['insertions']}</div></div>
    <div class="card"><div class="label">Suppressions</div><div class="val del">-{report['summary']['deletions']}</div></div>
    <div class="card"><div class="label">Commits</div><div class="val">{len(report['commits'])}</div></div>
  </div>

  <h2>Commits inclus</h2>
  <ul>{commit_items or '<li>Aucun nouveau commit.</li>'}</ul>

  <h2>Fichiers modifies</h2>
  <table>
    <thead><tr><th>Statut</th><th>Fichier</th><th class="num">Ajouts</th><th class="num">Suppressions</th></tr></thead>
    <tbody>{''.join(file_rows) or '<tr><td colspan="4">Aucun fichier modifie.</td></tr>'}</tbody>
  </table>

  <h2>Diff detaille</h2>
  <div class="diff-box">{render_diff_html(patch_text, max_patch_lines)}</div>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Genere un rapport de diff Git.")
    parser.add_argument("--base", help="Ref Git de base (tag, branche ou SHA)")
    parser.add_argument("--target", default="HEAD", help="Ref Git cible (defaut: HEAD)")
    parser.add_argument("--output-dir", default="reports", help="Repertoire de sortie")
    parser.add_argument(
        "--max-patch-lines",
        type=int,
        default=3000,
        help="Nombre max de lignes de diff incluses dans le HTML",
    )
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    target_sha = run_git(["rev-parse", args.target])
    base_ref = resolve_base_ref(args.base, args.target)

    if not base_ref:
        print("[WARN] Impossible de determiner une reference precedente (premier commit ?).", file=sys.stderr)
        base_ref = target_sha

    base_sha = run_git(["rev-parse", base_ref])

    name_status_raw = run_git(["diff", "--name-status", base_sha, target_sha])
    numstat_raw = run_git(["diff", "--numstat", base_sha, target_sha])
    patch_text = run_git(["diff", base_sha, target_sha])

    files = parse_name_status(name_status_raw)
    numstats = parse_numstat(numstat_raw)

    total_added = 0
    total_deleted = 0
    for f in files:
        st = numstats.get(f["path"], {"added": 0, "deleted": 0, "binary": False})
        f["added"] = st["added"]
        f["deleted"] = st["deleted"]
        f["binary"] = st["binary"]
        total_added += st["added"]
        total_deleted += st["deleted"]

    log_raw = run_git(
        ["log", "--pretty=format:%H%x1f%ad%x1f%an%x1f%s", "--date=short", f"{base_sha}..{target_sha}"],
        check=False,
    )
    commits = []
    for line in log_raw.splitlines():
        parts = line.split("\x1f")
        if len(parts) == 4:
            commits.append(
                {"sha": parts[0], "date": parts[1], "author": parts[2], "subject": parts[3]}
            )

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "base_ref": base_ref,
        "base_sha": base_sha,
        "target_ref": os.environ.get("CI_COMMIT_REF_NAME", args.target),
        "target_sha": target_sha,
        "summary": {
            "files_changed": len(files),
            "insertions": total_added,
            "deletions": total_deleted,
        },
        "commits": commits,
        "files": files,
    }

    (out_dir / "diff-report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "diff-report.md").write_text(build_markdown(report), encoding="utf-8")
    (out_dir / "diff-report.html").write_text(
        build_html(report, patch_text, args.max_patch_lines), encoding="utf-8"
    )

    print(
        f"[OK] Rapport diff genere dans {out_dir}/ "
        f"({len(files)} fichiers, +{total_added}/-{total_deleted})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
