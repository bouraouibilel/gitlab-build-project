#!/usr/bin/env python3
"""
Genere un rapport de diff de code (HTML, Markdown, JSON) entre la livraison TMA
courante et la reference precedente (tag precedent, CI_COMMIT_BEFORE_SHA ou HEAD~1).
Sans dependance externe (Python 3 standard library uniquement).
"""

import argparse
import difflib
import html
import json
import os
import re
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


HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")
POM_VERSION_TAG_RE = re.compile(
    r"^\s*<(version|revision|[A-Za-z0-9_.\-]+\.version)>([^<]*)</\1>\s*$"
)
WS_RE = re.compile(r"\s+")


def _is_pom_file(path: str) -> bool:
    return Path(path).name.lower() == "pom.xml"


def _is_ws_only_pair(old_text: str, new_text: str) -> bool:
    return WS_RE.sub("", old_text) == WS_RE.sub("", new_text)


def _is_pom_version_pair(old_text: str, new_text: str, is_pom: bool) -> bool:
    if not is_pom:
        return False
    m_old = POM_VERSION_TAG_RE.match(old_text)
    m_new = POM_VERSION_TAG_RE.match(new_text)
    if not m_old or not m_new:
        return False
    return m_old.group(1) == m_new.group(1)


def _row_filter_attrs(is_ws: bool, is_pom_ver: bool) -> str:
    attrs = []
    if is_ws:
        attrs.append('data-ws-only="1"')
    if is_pom_ver:
        attrs.append('data-pom-ver="1"')
    return (" " + " ".join(attrs)) if attrs else ""


def _highlight_intraline(old_text: str, new_text: str) -> tuple:
    """Met en evidence les fragments modifies entre deux lignes (style IntelliJ IDEA)."""
    sm = difflib.SequenceMatcher(None, old_text, new_text)
    old_parts: List[str] = []
    new_parts: List[str] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        o = html.escape(old_text[i1:i2])
        n = html.escape(new_text[j1:j2])
        if tag == "equal":
            old_parts.append(o)
            new_parts.append(n)
        elif tag == "replace":
            old_parts.append(f'<mark class="inl-del">{o}</mark>')
            new_parts.append(f'<mark class="inl-add">{n}</mark>')
        elif tag == "delete":
            old_parts.append(f'<mark class="inl-del">{o}</mark>')
        elif tag == "insert":
            new_parts.append(f'<mark class="inl-add">{n}</mark>')
    return "".join(old_parts), "".join(new_parts)


def _flush_change_block(
    dels: List[tuple],
    adds: List[tuple],
    sbs_rows: List[str],
    uni_rows: List[str],
    is_pom: bool = False,
) -> tuple:
    """
    Rend un bloc de modifications (dels/adds) en SBS et Unifie.
    Retourne (nb_lignes_reelles, nb_lignes_pom_ver, nb_lignes_ws).
    """
    block_ws = WS_RE.sub("", "".join(t for _, t in dels)) == WS_RE.sub(
        "", "".join(t for _, t in adds)
    )
    real_count = 0
    pom_ver_count = 0
    ws_count = 0

    max_len = max(len(dels), len(adds))
    for i in range(max_len):
        has_d = i < len(dels)
        has_a = i < len(adds)
        if has_d and has_a:
            ln_o, txt_o = dels[i]
            ln_n, txt_n = adds[i]
            is_ws = block_ws or _is_ws_only_pair(txt_o, txt_n)
            is_pv = (not is_ws) and _is_pom_version_pair(txt_o, txt_n, is_pom)
            if is_ws:
                ws_count += 1
            elif is_pv:
                pom_ver_count += 1
            else:
                real_count += 1
            fattrs = _row_filter_attrs(is_ws, is_pv)
            hi_o, hi_n = _highlight_intraline(txt_o, txt_n)
            sbs_rows.append(
                f'<tr class="chg-row"{fattrs}>'
                f'<td class="ln ln-mod">{ln_o}</td><td class="code sbs-del">{hi_o}</td>'
                f'<td class="ln ln-mod">{ln_n}</td><td class="code sbs-add">{hi_n}</td>'
                f'</tr>'
            )
            uni_rows.append(
                f'<tr class="uni-del chg-row"{fattrs}><td class="ln">{ln_o}</td><td class="ln"></td><td class="code">-{html.escape(txt_o)}</td></tr>'
            )
            uni_rows.append(
                f'<tr class="uni-add chg-row"{fattrs}><td class="ln"></td><td class="ln">{ln_n}</td><td class="code">+{html.escape(txt_n)}</td></tr>'
            )
        elif has_d:
            ln_o, txt_o = dels[i]
            is_ws = block_ws or (txt_o.strip() == "")
            if is_ws:
                ws_count += 1
            else:
                real_count += 1
            fattrs = _row_filter_attrs(is_ws, False)
            sbs_rows.append(
                f'<tr class="chg-row"{fattrs}>'
                f'<td class="ln ln-del">{ln_o}</td><td class="code sbs-del">{html.escape(txt_o)}</td>'
                f'<td class="ln ln-empty"></td><td class="code sbs-empty"></td>'
                f'</tr>'
            )
            uni_rows.append(
                f'<tr class="uni-del chg-row"{fattrs}><td class="ln">{ln_o}</td><td class="ln"></td><td class="code">-{html.escape(txt_o)}</td></tr>'
            )
        else:
            ln_n, txt_n = adds[i]
            is_ws = block_ws or (txt_n.strip() == "")
            if is_ws:
                ws_count += 1
            else:
                real_count += 1
            fattrs = _row_filter_attrs(is_ws, False)
            sbs_rows.append(
                f'<tr class="chg-row"{fattrs}>'
                f'<td class="ln ln-empty"></td><td class="code sbs-empty"></td>'
                f'<td class="ln ln-add">{ln_n}</td><td class="code sbs-add">{html.escape(txt_n)}</td>'
                f'</tr>'
            )
            uni_rows.append(
                f'<tr class="uni-add chg-row"{fattrs}><td class="ln"></td><td class="ln">{ln_n}</td><td class="code">+{html.escape(txt_n)}</td></tr>'
            )
    dels.clear()
    adds.clear()
    return real_count, pom_ver_count, ws_count


def _parse_file_diffs(patch_text: str, max_lines: int) -> tuple:
    files: List[dict] = []
    cur: Optional[dict] = None
    total_lines = 0
    truncated = False

    for line in patch_text.splitlines():
        total_lines += 1
        if total_lines > max_lines:
            truncated = True
            break
        if line.startswith("diff --git "):
            if cur:
                files.append(cur)
            parts = line.split(" ")
            b_path = parts[-1][2:] if len(parts) >= 4 and parts[-1].startswith("b/") else line[11:]
            cur = {"path": b_path, "lines": [], "added": 0, "deleted": 0}
            continue
        if cur is None:
            continue
        if line.startswith(("index ", "--- ", "+++ ", "new file mode ", "deleted file mode ", "rename ", "similarity ")):
            continue
        if line.startswith("+") and not line.startswith("+++"):
            cur["added"] += 1
        elif line.startswith("-") and not line.startswith("---"):
            cur["deleted"] += 1
        cur["lines"].append(line)

    if cur:
        files.append(cur)
    return files, truncated, len(patch_text.splitlines())


def render_diff_html(patch_text: str, max_lines: int, base_ref: str = "Avant", target_ref: str = "Apres") -> str:
    file_diffs, truncated, total_count = _parse_file_diffs(patch_text, max_lines)
    if not file_diffs:
        return '<div class="diff-empty">Aucune difference de contenu a afficher.</div>'

    blocks: List[str] = []
    for idx, fd in enumerate(file_diffs):
        sbs_rows: List[str] = []
        uni_rows: List[str] = []
        dels: List[tuple] = []
        adds: List[tuple] = []
        old_ln = 0
        new_ln = 0
        is_pom = _is_pom_file(fd["path"])
        f_real = 0
        f_pv = 0
        f_ws = 0

        for line in fd["lines"]:
            m = HUNK_HEADER_RE.match(line)
            if m:
                if dels or adds:
                    r, pv, ws = _flush_change_block(dels, adds, sbs_rows, uni_rows, is_pom=is_pom)
                    f_real += r
                    f_pv += pv
                    f_ws += ws
                old_ln = int(m.group(1))
                new_ln = int(m.group(2))
                ctx = html.escape(line)
                sbs_rows.append(f'<tr><td colspan="4" class="hunk-row">{ctx}</td></tr>')
                uni_rows.append(f'<tr><td colspan="3" class="hunk-row">{ctx}</td></tr>')
                continue
            if line.startswith("-"):
                dels.append((old_ln, line[1:]))
                old_ln += 1
            elif line.startswith("+"):
                adds.append((new_ln, line[1:]))
                new_ln += 1
            elif line.startswith("\\"):
                continue
            else:
                if dels or adds:
                    r, pv, ws = _flush_change_block(dels, adds, sbs_rows, uni_rows, is_pom=is_pom)
                    f_real += r
                    f_pv += pv
                    f_ws += ws
                txt = line[1:] if line.startswith(" ") else line
                esc = html.escape(txt)
                sbs_rows.append(
                    f'<tr>'
                    f'<td class="ln">{old_ln}</td><td class="code">{esc}</td>'
                    f'<td class="ln">{new_ln}</td><td class="code">{esc}</td>'
                    f'</tr>'
                )
                uni_rows.append(
                    f'<tr><td class="ln">{old_ln}</td><td class="ln">{new_ln}</td><td class="code"> {esc}</td></tr>'
                )
                old_ln += 1
                new_ln += 1

        if dels or adds:
            r, pv, ws = _flush_change_block(dels, adds, sbs_rows, uni_rows, is_pom=is_pom)
            f_real += r
            f_pv += pv
            f_ws += ws

        anchor = f"file-{idx}"
        fpath_esc = html.escape(fd["path"])
        tags_html = []
        if is_pom:
            tags_html.append('<span class="tag-pill tag-pom">pom.xml</span>')
        if f_pv > 0:
            tags_html.append(f'<span class="tag-pill tag-pv">{f_pv} ver.</span>')
        if f_ws > 0:
            tags_html.append(f'<span class="tag-pill tag-ws">{f_ws} esp./fmt</span>')
        blocks.append(
            f'<details class="file-card" id="{anchor}" '
            f'data-file-path="{fpath_esc}" '
            f'data-is-pom="{"1" if is_pom else "0"}" '
            f'data-real-count="{f_real}" '
            f'data-pv-count="{f_pv}" '
            f'data-ws-count="{f_ws}" open>'
            f'<summary class="file-head">'
            f'<span class="file-name">{fpath_esc} {" ".join(tags_html)}</span>'
            f'<span class="file-stats"><span class="add">+{fd["added"]}</span> <span class="del">-{fd["deleted"]}</span></span>'
            f'</summary>'
            f'<div class="view-sbs">'
            f'<table class="diff-tbl sbs-tbl">'
            f'<thead><tr><th class="ln-h">#</th><th>Avant ({html.escape(base_ref)})</th><th class="ln-h">#</th><th>Apres ({html.escape(target_ref)})</th></tr></thead>'
            f'<tbody>{"".join(sbs_rows) or "<tr><td colspan=4 class=diff-empty>(fichier binaire ou sans changement de texte)</td></tr>"}</tbody>'
            f'</table>'
            f'</div>'
            f'<div class="view-uni">'
            f'<table class="diff-tbl uni-tbl">'
            f'<tbody>{"".join(uni_rows) or "<tr><td colspan=3 class=diff-empty>(fichier binaire ou sans changement de texte)</td></tr>"}</tbody>'
            f'</table>'
            f'</div>'
            f'</details>'
        )

    if truncated:
        blocks.append(
            f'<div class="diff-meta">... Diff tronque a {max_lines} lignes '
            f'(total : {total_count} lignes).</div>'
        )
    return "\n".join(blocks)


def build_html(report: dict, patch_text: str, max_patch_lines: int) -> str:
    file_rows = []
    for idx, f in enumerate(report["files"]):
        badge_cls = f"badge-{f['status'].lower()}"
        file_rows.append(
            f"<tr class='summary-file-row' data-file-path='{html.escape(f['path'])}'>"
            f"<td><span class='badge {badge_cls}'>{html.escape(f['status'])}</span></td>"
            f"<td><a href='#file-{idx}' class='file-link'><code>{html.escape(f['path'])}</code></a></td>"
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
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 20px; color: #0f172a; background: #f1f5f9; }}
  h1, h2 {{ color: #0f172a; margin-bottom: 8px; }}
  .topbar {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 14px 0 20px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 18px; min-width: 140px; }}
  .card .label {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 600; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 3px; }}
  .summary-tbl {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; margin-bottom: 22px; }}
  .summary-tbl th, .summary-tbl td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #e2e8f0; font-size: 12.5px; }}
  .summary-tbl th {{ background: #f8fafc; font-size: 11px; text-transform: uppercase; color: #475569; }}
  .num {{ text-align: right; font-family: monospace; font-weight: 600; }}
  .add {{ color: #15803d; }}
  .del {{ color: #b91c1c; }}
  .muted {{ color: #64748b; }}
  .file-link {{ color: #1d4ed8; text-decoration: none; }}
  .file-link:hover {{ text-decoration: underline; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 10.5px; font-weight: 700; }}
  .badge-added {{ background: #dcfce7; color: #166534; }}
  .badge-modified {{ background: #dbeafe; color: #1e40af; }}
  .badge-deleted {{ background: #fee2e2; color: #991b1b; }}
  .badge-renamed {{ background: #fef3c7; color: #92400e; }}
  .mode-btns {{ display: flex; gap: 6px; }}
  .mode-btn {{ border: 1px solid #cbd5e1; background: #fff; padding: 6px 12px; border-radius: 7px; font-size: 12px; font-weight: 600; cursor: pointer; }}
  .mode-btn.active {{ background: #2563eb; border-color: #2563eb; color: #fff; }}
  .file-card {{ background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; margin-bottom: 14px; overflow: hidden; }}
  .file-head {{ display: flex; justify-content: space-between; align-items: center; padding: 8px 12px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; cursor: pointer; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; font-weight: 600; }}
  .file-stats {{ font-size: 12px; }}
  .diff-tbl {{ width: 100%; border-collapse: collapse; table-layout: fixed; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.45; }}
  .diff-tbl thead th {{ background: #eef2f6; color: #475569; font-size: 11px; padding: 4px 8px; border-bottom: 1px solid #cbd5e1; text-align: left; }}
  .sbs-tbl thead th.ln-h {{ width: 44px; text-align: right; }}
  .ln {{ width: 44px; text-align: right; padding: 0 6px; color: #64748b; background: #f8fafc; border-right: 1px solid #e2e8f0; user-select: none; vertical-align: top; }}
  .ln-del {{ background: #fee2e2; color: #991b1b; }}
  .ln-add {{ background: #dcfce7; color: #166534; }}
  .ln-mod {{ background: #dbeafe; color: #1e40af; }}
  .ln-empty {{ background: #f1f5f9; }}
  .code {{ padding: 0 8px; white-space: pre-wrap; word-break: break-word; vertical-align: top; border-right: 1px solid #e2e8f0; }}
  .sbs-del {{ background: #fef2f2; color: #7f1d1d; }}
  .sbs-add {{ background: #f0fdf4; color: #14532d; }}
  .sbs-empty {{ background: #f1f5f9; }}
  .uni-del td {{ background: #fef2f2; color: #7f1d1d; }}
  .uni-add td {{ background: #f0fdf4; color: #14532d; }}
  .inl-del {{ background: #fca5a5; color: #450a0a; border-radius: 2px; padding: 0 1px; }}
  .inl-add {{ background: #86efac; color: #052e16; border-radius: 2px; padding: 0 1px; }}
  .hunk-row {{ background: #eff6ff; color: #1d4ed8; font-weight: 600; padding: 3px 8px; border-top: 1px solid #bfdbfe; border-bottom: 1px solid #bfdbfe; }}
  .diff-empty, .diff-meta {{ padding: 12px; color: #64748b; font-size: 12px; }}
  .filter-bar {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px 18px; background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 10px 14px; margin: 12px 0 18px; font-size: 12.5px; }}
  .filter-bar label {{ display: inline-flex; align-items: center; gap: 6px; cursor: pointer; font-weight: 500; user-select: none; }}
  .filter-stats {{ margin-left: auto; color: #475569; font-size: 12px; font-weight: 600; }}
  .tag-pill {{ display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 10px; font-weight: 700; margin-left: 4px; vertical-align: middle; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
  .tag-pom {{ background: #fef3c7; color: #92400e; }}
  .tag-pv {{ background: #e0e7ff; color: #3730a3; }}
  .tag-ws {{ background: #e2e8f0; color: #475569; }}
  body.hide-pom-ver tr[data-pom-ver="1"] {{ display: none; }}
  body.hide-ws tr[data-ws-only="1"] {{ display: none; }}
  .filtered-hidden {{ display: none !important; }}
  body.mode-sbs .view-uni {{ display: none; }}
  body.mode-uni .view-sbs {{ display: none; }}
</style>
</head>
<body class="mode-sbs">
  <div class="topbar">
    <div>
      <h1>Rapport de Diff de Code (Livraison TMA)</h1>
      <div class="muted">Genere le {html.escape(report['generated_at'])} — Comparaison <code>{html.escape(report['base_ref'])}</code> &rarr; <code>{html.escape(report['target_ref'])}</code></div>
    </div>
    <div class="mode-btns">
      <button type="button" class="mode-btn active" id="btnSbs" onclick="setMode('sbs')">Cote a cote (IntelliJ)</button>
      <button type="button" class="mode-btn" id="btnUni" onclick="setMode('uni')">Unifie</button>
    </div>
  </div>

  <div class="cards">
    <div class="card"><div class="label">Fichiers impactes</div><div class="val">{report['summary']['files_changed']}</div></div>
    <div class="card"><div class="label">Ajouts</div><div class="val add">+{report['summary']['insertions']}</div></div>
    <div class="card"><div class="label">Suppressions</div><div class="val del">-{report['summary']['deletions']}</div></div>
    <div class="card"><div class="label">Commits</div><div class="val">{len(report['commits'])}</div></div>
  </div>

  <div class="filter-bar">
    <strong>Filtrer le bruit :</strong>
    <label><input type="checkbox" id="chkHidePomVer" onchange="applyFilters()"> Masquer changements de version (<code>pom.xml</code>)</label>
    <label><input type="checkbox" id="chkHideWs" onchange="applyFilters()"> Masquer espaces, sauts de ligne &amp; formatage</label>
    <button type="button" class="mode-btn" id="btnResetFilters" onclick="resetFilters()" style="display:none; padding:4px 10px; font-size:11.5px;">Réinitialiser</button>
    <span class="filter-stats" id="filterStats"></span>
  </div>

  <h2>Commits inclus</h2>
  <ul>{commit_items or '<li>Aucun nouveau commit.</li>'}</ul>

  <h2>Fichiers modifies</h2>
  <table class="summary-tbl">
    <thead><tr><th>Statut</th><th>Fichier</th><th class="num">Ajouts</th><th class="num">Suppressions</th></tr></thead>
    <tbody>{''.join(file_rows) or '<tr><td colspan="4">Aucun fichier modifie.</td></tr>'}</tbody>
  </table>

  <h2>Diff detaille</h2>
  {render_diff_html(patch_text, max_patch_lines, report['base_ref'], report['target_ref'])}

  <script>
    function setMode(m) {{
      document.body.classList.toggle('mode-sbs', m === 'sbs');
      document.body.classList.toggle('mode-uni', m === 'uni');
      document.getElementById('btnSbs').classList.toggle('active', m === 'sbs');
      document.getElementById('btnUni').classList.toggle('active', m === 'uni');
    }}

    function applyFilters() {{
      const hidePomVer = document.getElementById('chkHidePomVer').checked;
      const hideWs = document.getElementById('chkHideWs').checked;
      document.body.classList.toggle('hide-pom-ver', hidePomVer);
      document.body.classList.toggle('hide-ws', hideWs);

      const cards = document.querySelectorAll('.file-card');
      const hiddenPaths = new Set();
      let hiddenLines = 0;

      cards.forEach(card => {{
        const realCount = Number(card.dataset.realCount || 0);
        const pvCount = Number(card.dataset.pvCount || 0);
        const wsCount = Number(card.dataset.wsCount || 0);
        const totalChanges = realCount + pvCount + wsCount;
        const visibleChanges = realCount + (hidePomVer ? 0 : pvCount) + (hideWs ? 0 : wsCount);
        const hiddenForCard = (hidePomVer ? pvCount : 0) + (hideWs ? wsCount : 0);
        hiddenLines += hiddenForCard;

        const shouldHideCard = (hidePomVer || hideWs) && totalChanges > 0 && visibleChanges === 0;
        card.classList.toggle('filtered-hidden', shouldHideCard);
        if (shouldHideCard) {{
          hiddenPaths.add(card.dataset.filePath || '');
        }}
      }});

      document.querySelectorAll('.summary-file-row').forEach(row => {{
        const fp = row.dataset.filePath || '';
        row.classList.toggle('filtered-hidden', hiddenPaths.has(fp));
      }});

      const statsEl = document.getElementById('filterStats');
      const resetBtn = document.getElementById('btnResetFilters');
      if (hidePomVer || hideWs) {{
        const shown = cards.length - hiddenPaths.size;
        statsEl.textContent = `${{shown}} / ${{cards.length}} fichiers affichés (${{hiddenPaths.size}} masqué(s), ${{hiddenLines}} modif. ignorée(s))`;
        resetBtn.style.display = '';
      }} else {{
        statsEl.textContent = `${{cards.length}} fichier(s) — aucun filtre actif`;
        resetBtn.style.display = 'none';
      }}
    }}

    function resetFilters() {{
      document.getElementById('chkHidePomVer').checked = false;
      document.getElementById('chkHideWs').checked = false;
      applyFilters();
    }}

    applyFilters();
  </script>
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
