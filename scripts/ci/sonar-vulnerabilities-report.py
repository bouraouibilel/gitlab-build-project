#!/usr/bin/env python3
"""
Interroge l'API REST SonarQube pour aligner le rapport avec la page Mesures de SonarQube :
  - Mesures globales (/api/measures/component) : Bugs, Vulnerabilites, Code Smells,
    Security Hotspots, Couverture, Duplications, NCLOC, Quality Gate, notes A-E
  - Controle de Quality Gate sur la couverture (seuil configurable, defaut : 80%)
  - Extraction de toutes les anomalies ouvertes (resolved=false) : VULNERABILITY, BUG, CODE_SMELL
    et Security Hotspots (--include-hotspots)
  - Identification explicite des nouvelles anomalies / nouvelles vulnerabilites (inNewCodePeriod=true)
  - Export JSON, CSV et HTML
Sans dependance externe (Python 3.6+ standard library uniquement).
"""

import argparse
import base64
import csv
import html
import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set

MEASURE_KEYS = [
    "alert_status",
    "bugs",
    "vulnerabilities",
    "code_smells",
    "security_hotspots",
    "coverage",
    "new_coverage",
    "duplicated_lines_density",
    "new_duplicated_lines_density",
    "ncloc",
    "new_lines",
    "reliability_rating",
    "security_rating",
    "sqale_rating",
    "security_review_rating",
    "new_reliability_rating",
    "new_security_rating",
    "new_maintainability_rating",
    "new_security_review_rating",
    "new_bugs",
    "new_vulnerabilities",
    "new_code_smells",
    "new_security_hotspots",
]

RATING_MAP = {"1.0": "A", "2.0": "B", "3.0": "C", "4.0": "D", "5.0": "E"}


def sonar_get(base_url: str, token: str, endpoint: str, params: dict, insecure: bool = False) -> dict:
    query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None and v != ""})
    url = f"{base_url.rstrip('/')}{endpoint}?{query}"

    auth_bytes = f"{token}:".encode("utf-8")
    auth_header = "Basic " + base64.b64encode(auth_bytes).decode("ascii")

    req = urllib.request.Request(
        url,
        headers={
            "Authorization": auth_header,
            "Accept": "application/json",
        },
    )

    ctx = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_for_ce_task(
    base_url: str,
    token: str,
    project_key: str,
    timeout_seconds: int = 180,
    poll_interval: int = 5,
    insecure: bool = False,
) -> None:
    """
    Attend que la tache de fond (Compute Engine) SonarQube en cours pour le projet
    soit terminee avant d'interroger les mesures et anomalies.
    """
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            data = sonar_get(
                base_url,
                token,
                "/api/ce/component",
                {"component": project_key},
                insecure=insecure,
            )
        except Exception as exc:
            print(f"[WARN] Impossible de verifier l'etat Compute Engine SonarQube : {exc}", file=sys.stderr)
            return

        queue = data.get("queue", [])
        current = data.get("current") or {}
        current_status = current.get("status", "")

        if not queue and current_status not in ("PENDING", "IN_PROGRESS"):
            print(f"[INFO] Analyse SonarQube terminee (statut CE : {current_status or 'OK'}).")
            return

        print(
            f"[INFO] Analyse SonarQube en cours (queue={len(queue)}, statut={current_status})... "
            f"nouvelle verification dans {poll_interval}s."
        )
        time.sleep(poll_interval)

    print(
        f"[WARN] Delai d'attente ({timeout_seconds}s) depasse pour la tache SonarQube ; "
        "poursuite avec les donnees disponibles.",
        file=sys.stderr,
    )


def fetch_measures(
    base_url: str,
    token: str,
    project_key: str,
    branch: Optional[str],
    insecure: bool,
) -> Dict[str, str]:
    params = {
        "component": project_key,
        "metricKeys": ",".join(MEASURE_KEYS),
        "branch": branch,
    }
    try:
        data = sonar_get(base_url, token, "/api/measures/component", params, insecure=insecure)
    except Exception as exc:
        print(f"[WARN] Impossible de lire /api/measures/component : {exc}", file=sys.stderr)
        return {}

    result: Dict[str, str] = {}
    comp = data.get("component") or {}
    for m in comp.get("measures") or []:
        metric = m.get("metric")
        if not metric:
            continue
        if "value" in m and m["value"] is not None:
            result[metric] = str(m["value"])
        elif m.get("period") and m["period"].get("value") is not None:
            result[metric] = str(m["period"]["value"])
        elif m.get("periods") and isinstance(m["periods"], list) and m["periods"][0].get("value") is not None:
            result[metric] = str(m["periods"][0]["value"])
    return result


def evaluate_coverage_gate(measures: Dict[str, str], threshold: float) -> dict:
    raw_cov = measures.get("coverage")
    cov_val: Optional[float] = None
    if raw_cov is not None:
        try:
            cov_val = float(raw_cov)
        except ValueError:
            cov_val = None

    raw_new_cov = measures.get("new_coverage")
    new_cov_val: Optional[float] = None
    if raw_new_cov is not None:
        try:
            new_cov_val = float(raw_new_cov)
        except ValueError:
            new_cov_val = None

    sonar_qg = measures.get("alert_status") or "UNKNOWN"
    if cov_val is None:
        cov_status = "NO_DATA"
        cov_ok = None
    elif cov_val >= threshold:
        cov_status = "OK"
        cov_ok = True
    else:
        cov_status = "KO"
        cov_ok = False

    return {
        "threshold": threshold,
        "coverage": cov_val,
        "new_coverage": new_cov_val,
        "coverage_status": cov_status,
        "coverage_ok": cov_ok,
        "sonar_quality_gate": sonar_qg,
    }


def _fetch_issue_keys_in_new_code(
    base_url: str,
    token: str,
    project_key: str,
    branch: Optional[str],
    types: str,
    insecure: bool,
) -> Set[str]:
    """
    Recupere les cles d'issues presentes dans le New Code.
    Tente d'abord `inNewCodePeriod=true` (SonarQube 9.x/10.x), puis `sinceLeakPeriod=true`
    en fallback pour compatibilite SonarQube 8.9.
    """
    for param_name in ("inNewCodePeriod", "sinceLeakPeriod"):
        keys: Set[str] = set()
        page = 1
        page_size = 500
        had_error = False
        while True:
            params = {
                "componentKeys": project_key,
                "types": types,
                "resolved": "false",
                param_name: "true",
                "branch": branch,
                "ps": page_size,
                "p": page,
            }
            try:
                data = sonar_get(base_url, token, "/api/issues/search", params, insecure=insecure)
            except Exception as exc:
                print(f"[WARN] Impossible de filtrer {param_name} : {exc}", file=sys.stderr)
                had_error = True
                break
            issues = data.get("issues", [])
            for issue in issues:
                k = issue.get("key")
                if k:
                    keys.add(k)
            total = data.get("total", len(keys))
            if page * page_size >= total or not issues or page >= 20:
                break
            page += 1
        if keys or (not had_error and param_name == "sinceLeakPeriod"):
            return keys
    return set()


def fetch_issues(
    base_url: str,
    token: str,
    project_key: str,
    branch: Optional[str],
    types: str,
    severities: Optional[str],
    insecure: bool,
    new_code_keys: Optional[Set[str]] = None,
) -> List[dict]:
    items: List[dict] = []
    page = 1
    page_size = 500
    new_keys = new_code_keys or set()

    while True:
        params = {
            "componentKeys": project_key,
            "types": types,
            "resolved": "false",
            "severities": severities,
            "branch": branch,
            "ps": page_size,
            "p": page,
        }
        data = sonar_get(base_url, token, "/api/issues/search", params, insecure=insecure)
        issues = data.get("issues", [])
        for issue in issues:
            key = issue.get("key", "")
            component = issue.get("component", "")
            file_path = component.split(":", 1)[1] if ":" in component else component
            issue_url = (
                f"{base_url.rstrip('/')}/project/issues"
                f"?id={urllib.parse.quote(project_key)}&open={urllib.parse.quote(key)}"
            )
            if branch:
                issue_url += f"&branch={urllib.parse.quote(branch)}"

            items.append(
                {
                    "key": key,
                    "type": issue.get("type", "VULNERABILITY"),
                    "severity": issue.get("severity", "MAJOR"),
                    "status": issue.get("status", "OPEN"),
                    "rule": issue.get("rule", ""),
                    "message": issue.get("message", ""),
                    "component": component,
                    "file": file_path,
                    "line": issue.get("line") or issue.get("textRange", {}).get("startLine"),
                    "effort": issue.get("effort", ""),
                    "creationDate": issue.get("creationDate", ""),
                    "tags": issue.get("tags", []),
                    "is_new": key in new_keys,
                    "url": issue_url,
                }
            )

        total = data.get("total", len(items))
        if page * page_size >= total or not issues or page >= 20:
            break
        page += 1

    return items


def _fetch_hotspot_keys_in_new_code(
    base_url: str,
    token: str,
    project_key: str,
    branch: Optional[str],
    insecure: bool,
) -> Set[str]:
    keys: Set[str] = set()
    page = 1
    page_size = 500
    while True:
        params = {
            "projectKey": project_key,
            "status": "TO_REVIEW",
            "inNewCodePeriod": "true",
            "branch": branch,
            "ps": page_size,
            "p": page,
        }
        try:
            data = sonar_get(base_url, token, "/api/hotspots/search", params, insecure=insecure)
        except Exception:
            break
        hotspots = data.get("hotspots", [])
        for hs in hotspots:
            k = hs.get("key")
            if k:
                keys.add(k)
        paging = data.get("paging", {})
        total = paging.get("total", len(keys))
        if page * page_size >= total or not hotspots or page >= 20:
            break
        page += 1
    return keys


def fetch_hotspots(
    base_url: str,
    token: str,
    project_key: str,
    branch: Optional[str],
    insecure: bool,
    new_hotspot_keys: Optional[Set[str]] = None,
) -> List[dict]:
    items: List[dict] = []
    page = 1
    page_size = 500
    new_keys = new_hotspot_keys or set()

    while True:
        params = {
            "projectKey": project_key,
            "status": "TO_REVIEW",
            "branch": branch,
            "ps": page_size,
            "p": page,
        }
        try:
            data = sonar_get(base_url, token, "/api/hotspots/search", params, insecure=insecure)
        except Exception as exc:
            print(f"[WARN] Impossible de lire /api/hotspots/search : {exc}", file=sys.stderr)
            break
        hotspots = data.get("hotspots", [])
        for hs in hotspots:
            key = hs.get("key", "")
            component = hs.get("component", "")
            file_path = component.split(":", 1)[1] if ":" in component else component
            prob = hs.get("vulnerabilityProbability", "MEDIUM")
            sev_map = {"HIGH": "CRITICAL", "MEDIUM": "MAJOR", "LOW": "MINOR"}
            hs_url = (
                f"{base_url.rstrip('/')}/security_hotspots"
                f"?id={urllib.parse.quote(project_key)}&hotspots={urllib.parse.quote(key)}"
            )
            if branch:
                hs_url += f"&branch={urllib.parse.quote(branch)}"

            items.append(
                {
                    "key": key,
                    "type": "SECURITY_HOTSPOT",
                    "severity": sev_map.get(prob, "MAJOR"),
                    "status": hs.get("status", "TO_REVIEW"),
                    "rule": hs.get("ruleKey", ""),
                    "message": hs.get("message", ""),
                    "component": component,
                    "file": file_path,
                    "line": hs.get("line"),
                    "effort": "",
                    "creationDate": hs.get("creationDate", ""),
                    "tags": [f"hotspot-{prob.lower()}"],
                    "is_new": key in new_keys,
                    "url": hs_url,
                }
            )

        paging = data.get("paging", {})
        total = paging.get("total", len(items))
        if page * page_size >= total or not hotspots or page >= 20:
            break
        page += 1

    return items


def write_csv(path: Path, findings: List[dict]) -> None:
    fieldnames = ["key", "type", "severity", "is_new", "status", "rule", "file", "line", "message", "creationDate", "url"]
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for item in findings:
            writer.writerow({k: item.get(k, "") for k in fieldnames})


def _rating_badge(raw: Optional[str]) -> str:
    letter = RATING_MAP.get(str(raw or ""), "-")
    cls = {
        "A": "qg-ok",
        "B": "qg-ok",
        "C": "qg-warn",
        "D": "qg-err",
        "E": "qg-err",
    }.get(letter, "qg-neutral")
    return f"<span class='pill {cls}'>{letter}</span>"


def build_sonar_links(base_url: str, project_key: str, branch: Optional[str]) -> Dict[str, str]:
    root = base_url.rstrip("/")
    q_id = urllib.parse.quote(project_key)
    br = f"&branch={urllib.parse.quote(branch)}" if branch else ""
    return {
        "dashboard": f"{root}/dashboard?id={q_id}{br}",
        "measures": f"{root}/component_measures?id={q_id}{br}",
        "issues_all": f"{root}/project/issues?id={q_id}&resolved=false{br}",
        "issues_new": f"{root}/project/issues?id={q_id}&resolved=false&inNewCodePeriod=true{br}",
        "hotspots": f"{root}/security_hotspots?id={q_id}{br}",
    }


def _rating_letter(raw: Optional[str]) -> str:
    return RATING_MAP.get(str(raw or ""), "-")


def _rating_color(letter: str) -> str:
    return {
        "A": "#16a34a",
        "B": "#65a30d",
        "C": "#d97706",
        "D": "#ea580c",
        "E": "#dc2626",
    }.get(letter, "#64748b")


def generate_board_svg(report: dict) -> str:
    """Genere un snapshot visuel SVG fidele au tableau de bord SonarQube (Overview / New Code)."""
    measures = report.get("measures") or {}
    qg = report.get("quality_gate") or {}
    by_type = report.get("summary", {}).get("by_type", {})
    sonar_qg = str(qg.get("sonar_quality_gate") or "UNKNOWN")
    qg_bg = "#16a34a" if sonar_qg == "OK" else ("#dc2626" if sonar_qg == "ERROR" else "#d97706")
    qg_txt = "PASSED" if sonar_qg == "OK" else ("FAILED" if sonar_qg == "ERROR" else sonar_qg)

    cov_val = qg.get("coverage")
    cov_str = f"{cov_val:.1f}%" if cov_val is not None else "N/A"
    new_cov_val = qg.get("new_coverage")
    new_cov_str = f"{new_cov_val:.1f}%" if new_cov_val is not None else "N/A"

    overall_cards = [
        ("Bugs", measures.get("bugs", str(by_type.get("BUG", 0))), _rating_letter(measures.get("reliability_rating"))),
        ("Vulnerabilites", measures.get("vulnerabilities", str(by_type.get("VULNERABILITY", 0))), _rating_letter(measures.get("security_rating"))),
        ("Hotspots", measures.get("security_hotspots", str(by_type.get("SECURITY_HOTSPOT", 0))), _rating_letter(measures.get("security_review_rating"))),
        ("Code Smells", measures.get("code_smells", str(by_type.get("CODE_SMELL", 0))), _rating_letter(measures.get("sqale_rating"))),
        ("Couverture", cov_str, "OK" if qg.get("coverage_status") == "OK" else ("KO" if qg.get("coverage_status") == "KO" else "-")),
        ("Duplications", f"{measures.get('duplicated_lines_density', '-')}%", f"{measures.get('ncloc', '-')} L"),
    ]
    new_cards = [
        ("Nouveaux Bugs", measures.get("new_bugs", str(sum(1 for f in report.get("findings", []) if f.get("is_new") and f.get("type") == "BUG"))), _rating_letter(measures.get("new_reliability_rating"))),
        ("Nouv. Vulns", measures.get("new_vulnerabilities", str(report.get("summary", {}).get("new_vulnerabilities_count", 0))), _rating_letter(measures.get("new_security_rating"))),
        ("Nouv. Hotspots", measures.get("new_security_hotspots", str(sum(1 for f in report.get("findings", []) if f.get("is_new") and f.get("type") == "SECURITY_HOTSPOT"))), _rating_letter(measures.get("new_security_review_rating"))),
        ("Nouv. Smells", measures.get("new_code_smells", str(sum(1 for f in report.get("findings", []) if f.get("is_new") and f.get("type") == "CODE_SMELL"))), _rating_letter(measures.get("new_maintainability_rating"))),
        ("Couv. New Code", new_cov_str, f"Gate {qg.get('threshold', 80):.0f}%"),
        ("Dup. New Code", f"{measures.get('new_duplicated_lines_density', '-')}%", f"{measures.get('new_lines', '-')} L"),
    ]

    def _draw_row(cards: List[tuple], y_offset: int) -> str:
        parts: List[str] = []
        w = 152
        gap = 12
        for idx, (lbl, val, badge) in enumerate(cards):
            x = 24 + idx * (w + gap)
            bcol = _rating_color(badge) if badge in ("A", "B", "C", "D", "E") else ("#16a34a" if badge == "OK" else ("#dc2626" if badge == "KO" else "#475569"))
            parts.append(
                f'<rect x="{x}" y="{y_offset}" width="{w}" height="74" rx="8" fill="#ffffff" stroke="#e2e8f0" stroke-width="1"/>'
                f'<text x="{x + 12}" y="{y_offset + 22}" font-size="11" font-weight="600" fill="#64748b">{html.escape(lbl)}</text>'
                f'<text x="{x + 12}" y="{y_offset + 54}" font-size="22" font-weight="700" fill="#0f172a">{html.escape(str(val))}</text>'
                f'<rect x="{x + w - 46}" y="{y_offset + 34}" width="34" height="22" rx="11" fill="{bcol}"/>'
                f'<text x="{x + w - 29}" y="{y_offset + 49}" text-anchor="middle" font-size="11" font-weight="700" fill="#ffffff">{html.escape(str(badge))}</text>'
            )
        return "".join(parts)

    proj_lbl = html.escape(str(report.get("project_key") or ""))
    ver_lbl = html.escape(str(report.get("git_ref") or report.get("branch") or "default"))
    gen_lbl = html.escape(str(report.get("generated_at") or ""))
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="1020" height="310" viewBox="0 0 1020 310" '
        f'style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;">'
        f'<rect width="1020" height="310" rx="12" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1"/>'
        f'<rect width="1020" height="58" rx="12" fill="#0f172a"/>'
        f'<rect y="46" width="1020" height="12" fill="#0f172a"/>'
        f'<text x="24" y="27" font-size="15" font-weight="700" fill="#ffffff">SonarQube Board — {proj_lbl}</text>'
        f'<text x="24" y="45" font-size="11.5" fill="#94a3b8">Version / Ref : {ver_lbl}  |  Genere le {gen_lbl}</text>'
        f'<rect x="860" y="14" width="136" height="30" rx="15" fill="{qg_bg}"/>'
        f'<text x="928" y="34" text-anchor="middle" font-size="12" font-weight="700" fill="#ffffff">QG : {html.escape(qg_txt)}</text>'
        f'<text x="24" y="84" font-size="12" font-weight="700" fill="#1d4ed8">NEW CODE (NOUVELLES DETECTIONS)</text>'
        f'{_draw_row(new_cards, 94)}'
        f'<text x="24" y="196" font-size="12" font-weight="700" fill="#334155">OVERALL CODE (VUE GLOBALE)</text>'
        f'{_draw_row(overall_cards, 206)}'
        f'</svg>'
    )


def try_capture_board_screenshot(dashboard_url: str, out_png: Path) -> bool:
    """
    Tente une capture d'ecran reelle du dashboard SonarQube si Chromium/Chrome ou wkhtmltoimage
    est installe sur le serveur de build (best-effort, sans faire echouer le pipeline).
    """
    for browser in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        exe = shutil.which(browser)
        if not exe:
            continue
        cmd = [
            exe,
            "--headless",
            "--disable-gpu",
            "--no-sandbox",
            "--ignore-certificate-errors",
            "--window-size=1440,900",
            f"--screenshot={str(out_png)}",
            dashboard_url,
        ]
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
            if res.returncode == 0 and out_png.is_file() and out_png.stat().st_size > 8000:
                print(f"[INFO] Capture d'ecran du board SonarQube generee via {browser} : {out_png}")
                return True
        except Exception:
            continue

    wk = shutil.which("wkhtmltoimage")
    if wk:
        try:
            res = subprocess.run(
                [wk, "--quality", "85", "--width", "1440", dashboard_url, str(out_png)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=25,
            )
            if res.returncode == 0 and out_png.is_file() and out_png.stat().st_size > 8000:
                print(f"[INFO] Capture d'ecran du board SonarQube generee via wkhtmltoimage : {out_png}")
                return True
        except Exception:
            pass
    return False


def _render_findings_rows(items: List[dict], empty_msg: str) -> str:
    if not items:
        return f"<tr class='empty-row'><td colspan='7'>{html.escape(empty_msg)}</td></tr>"
    rows = []
    for item in items:
        sev = item["severity"]
        is_new = bool(item.get("is_new"))
        new_badge = "<span class='pill qg-err'>NOUVEAU</span>" if is_new else "<span class='pill qg-neutral'>Existant</span>"
        period_val = "new" if is_new else "old"
        search_blob = f"{item.get('rule', '')} {item.get('file', '')} {item.get('message', '')} {item.get('type', '')} {sev}".lower()
        rows.append(
            f"<tr class='finding-row' data-period='{period_val}' data-type='{html.escape(item['type'])}' "
            f"data-sev='{html.escape(sev)}' data-search='{html.escape(search_blob)}'>"
            f"<td><span class='sev sev-{sev.lower()}'>{html.escape(sev)}</span></td>"
            f"<td>{html.escape(item['type'])}</td>"
            f"<td>{new_badge}</td>"
            f"<td><code>{html.escape(item['rule'])}</code></td>"
            f"<td><code>{html.escape(item['file'])}</code>{':' + str(item['line']) if item.get('line') else ''}</td>"
            f"<td>{html.escape(item['message'])}</td>"
            f"<td><a href='{html.escape(item['url'])}' target='_blank'>{html.escape(item['key'][:12])}</a></td>"
            f"</tr>"
        )
    return "".join(rows)


def write_html(path: Path, report: dict, board_svg: str = "", board_png_b64: str = "") -> None:
    measures = report.get("measures") or {}
    qg = report.get("quality_gate") or {}
    links = report.get("links") or {}
    counts = report["summary"]["by_severity"]
    by_type = report["summary"]["by_type"]
    findings = report.get("findings") or []
    new_total = report["summary"].get("new_total", 0)
    old_total = max(0, report["summary"].get("total", 0) - new_total)
    new_vulns = report.get("new_vulnerabilities") or []
    new_findings = [f for f in findings if f.get("is_new")]
    new_by_type: Dict[str, int] = {}
    new_by_sev: Dict[str, int] = {}
    for nf in new_findings:
        nt = nf.get("type") or "UNKNOWN"
        ns = nf.get("severity") or "UNKNOWN"
        new_by_type[nt] = new_by_type.get(nt, 0) + 1
        new_by_sev[ns] = new_by_sev.get(ns, 0) + 1

    def _m(key: str, fallback: str = "-") -> str:
        val = measures.get(key)
        return str(val) if val not in (None, "") else fallback

    ov_vulns_txt = _m("vulnerabilities", str(by_type.get("VULNERABILITY", 0)))
    ov_bugs_txt = _m("bugs", str(by_type.get("BUG", 0)))
    ov_smells_txt = _m("code_smells", str(by_type.get("CODE_SMELL", 0)))
    ov_hs_txt = _m("security_hotspots", str(by_type.get("SECURITY_HOTSPOT", 0)))
    ov_dup_txt = f"{_m('duplicated_lines_density', '-')}%" if measures.get("duplicated_lines_density") not in (None, "") else "N/A"

    nw_vulns_txt = _m("new_vulnerabilities", str(new_by_type.get("VULNERABILITY", len(new_vulns))))
    nw_bugs_txt = _m("new_bugs", str(new_by_type.get("BUG", 0)))
    nw_smells_txt = _m("new_code_smells", str(new_by_type.get("CODE_SMELL", 0)))
    nw_hs_txt = _m("new_security_hotspots", str(new_by_type.get("SECURITY_HOTSPOT", 0)))
    nw_dup_txt = f"{_m('new_duplicated_lines_density', '-')}%" if measures.get("new_duplicated_lines_density") not in (None, "") else "N/A"

    cov_val = qg.get("coverage")
    cov_str = f"{cov_val:.1f}%" if cov_val is not None else "N/A"
    cov_cls = "qg-ok" if qg.get("coverage_status") == "OK" else ("qg-err" if qg.get("coverage_status") == "KO" else "qg-neutral")
    sonar_qg = qg.get("sonar_quality_gate", "UNKNOWN")
    sonar_qg_cls = "qg-ok" if sonar_qg == "OK" else ("qg-err" if sonar_qg == "ERROR" else "qg-warn")

    new_cov_val = qg.get("new_coverage")
    new_cov_str = f"{new_cov_val:.1f}%" if new_cov_val is not None else "N/A"
    new_cov_cls = (
        "qg-ok" if (new_cov_val is not None and new_cov_val >= qg.get("threshold", 80))
        else ("qg-err" if new_cov_val is not None else "qg-neutral")
    )

    links_html = ""
    if links.get("dashboard"):
        links_html = (
            "<div class='sonar-links'>"
            f"<a class='btn-link btn-primary' href='{html.escape(links['dashboard'])}' target='_blank'>Ouvrir le Board SonarQube &#8599;</a>"
            f"<a class='btn-link' href='{html.escape(links.get('measures', links['dashboard']))}' target='_blank'>Mesures SonarQube &#8599;</a>"
            f"<a class='btn-link' href='{html.escape(links.get('issues_new', links['dashboard']))}' target='_blank'>Issues New Code ({new_total}) &#8599;</a>"
            f"<a class='btn-link' href='{html.escape(links.get('issues_all', links['dashboard']))}' target='_blank'>Toutes les issues ({len(findings)}) &#8599;</a>"
            "</div>"
        )

    board_visual_html = ""
    if board_png_b64:
        board_visual_html = (
            "<div class='board-box'>"
            "<h3>Capture du Board SonarQube</h3>"
            f"<a href='{html.escape(links.get('dashboard', '#'))}' target='_blank'>"
            f"<img src='data:image/png;base64,{board_png_b64}' alt='Capture SonarQube Board' style='max-width:100%; border-radius:8px; border:1px solid #cbd5e1;'/>"
            "</a></div>"
        )
    elif board_svg:
        board_visual_html = (
            "<div class='board-box'>"
            "<h3>Apercu du Board SonarQube (Snapshot API)</h3>"
            f"<a href='{html.escape(links.get('dashboard', '#'))}' target='_blank' style='display:block;'>{board_svg}</a>"
            "</div>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport SonarQube - {html.escape(report['project_key'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
  h1, h2, h3 {{ margin-bottom: 8px; }}
  .sub {{ color: #64748b; font-size: 13px; margin-bottom: 12px; }}
  .sonar-links {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }}
  .btn-link {{ display: inline-flex; align-items: center; gap: 5px; padding: 7px 12px; border-radius: 7px; border: 1px solid #cbd5e1; background: #fff; color: #0f172a; font-size: 12.5px; font-weight: 600; text-decoration: none; }}
  .btn-link:hover {{ background: #f1f5f9; }}
  .btn-primary {{ background: #2563eb; border-color: #2563eb; color: #fff; }}
  .btn-primary:hover {{ background: #1d4ed8; }}
  .board-box {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 14px 16px; margin-bottom: 22px; overflow-x: auto; }}
  .board-box h3 {{ margin-top: 0; font-size: 14px; color: #334155; }}
  .view-tabs {{ display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; }}
  .view-tab {{ border: 1px solid #cbd5e1; background: #fff; color: #334155; padding: 7px 14px; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer; }}
  .view-tab.active {{ background: #2563eb; border-color: #2563eb; color: #fff; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 16px; }}
  .card .label {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 600; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; display: flex; align-items: center; gap: 8px; }}
  .card .hint {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .qg-ok {{ background: #dcfce7; color: #15803d; }}
  .qg-warn {{ background: #fef3c7; color: #b45309; }}
  .qg-err {{ background: #fee2e2; color: #b91c1c; }}
  .qg-neutral {{ background: #e2e8f0; color: #334155; }}
  .filter-bar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px 14px; margin-bottom: 14px; }}
  .filter-bar select, .filter-bar input {{ padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 7px; font-size: 12.5px; background: #fff; }}
  .filter-bar input {{ min-width: 220px; flex: 1; }}
  .filter-count {{ font-size: 12px; font-weight: 600; color: #475569; margin-left: auto; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; margin-bottom: 26px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; font-size: 12.5px; vertical-align: top; }}
  th {{ background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }}
  .sev {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 10.5px; font-weight: 700; color: #fff; }}
  .sev-blocker {{ background: #7f1d1d; }}
  .sev-critical {{ background: #dc2626; }}
  .sev-major {{ background: #ea580c; }}
  .sev-minor {{ background: #ca8a04; }}
  .sev-info {{ background: #2563eb; }}
</style>
</head>
<body>
  <h1>Rapport SonarQube &amp; Mesures</h1>
  <div class="sub">
    Projet : <strong>{html.escape(report['project_key'])}</strong> |
    Version / Ref : <code>{html.escape(report.get('git_ref') or report['branch'] or 'default')}</code> |
    Types : <code>{html.escape(report['types'])}</code> |
    Genere le {html.escape(report['generated_at'])}
  </div>
  {links_html}
  {board_visual_html}

  <h2>Vue SonarQube (Nouvelles vs Total / Overall Code)</h2>
  <div class="view-tabs">
    <button type="button" class="view-tab active" id="tabOverall" onclick="setSonarView('all')">Total / Overall Code ({len(findings)})</button>
    <button type="button" class="view-tab" id="tabNewVuln" onclick="setSonarView('new_vuln')">Nouvelles vulnérabilités ({len(new_vulns)})</button>
    <button type="button" class="view-tab" id="tabNew" onclick="setSonarView('new')">New Code — Toutes nouvelles ({new_total})</button>
    <button type="button" class="view-tab" id="tabOld" onclick="setSonarView('old')">Anciennes / Existantes ({old_total})</button>
  </div>

  <div class="cards" id="cardsOverall">
    <div class="card"><div class="label">Quality Gate Sonar</div><div class="val"><span class="pill {sonar_qg_cls}">{html.escape(sonar_qg)}</span></div></div>
    <div class="card"><div class="label">Couverture (Gate &ge; {qg.get('threshold', 80):.0f}%)</div><div class="val">{cov_str} <span class="pill {cov_cls}">{html.escape(qg.get('coverage_status', 'NO_DATA'))}</span></div><div class="hint">Nouveau code : {new_cov_str}</div></div>
    <div class="card"><div class="label">Vulnerabilites</div><div class="val">{html.escape(ov_vulns_txt)} {_rating_badge(measures.get('security_rating'))}</div><div class="hint">Nouvelles : {html.escape(nw_vulns_txt)}</div></div>
    <div class="card"><div class="label">Bugs</div><div class="val">{html.escape(ov_bugs_txt)} {_rating_badge(measures.get('reliability_rating'))}</div><div class="hint">Nouveaux : {html.escape(nw_bugs_txt)}</div></div>
    <div class="card"><div class="label">Code Smells</div><div class="val">{html.escape(ov_smells_txt)} {_rating_badge(measures.get('sqale_rating'))}</div><div class="hint">Nouveaux : {html.escape(nw_smells_txt)}</div></div>
    <div class="card"><div class="label">Security Hotspots</div><div class="val">{html.escape(ov_hs_txt)} {_rating_badge(measures.get('security_review_rating'))}</div><div class="hint">Nouveaux : {html.escape(nw_hs_txt)}</div></div>
    <div class="card"><div class="label">Duplications</div><div class="val">{html.escape(ov_dup_txt)}</div><div class="hint">Lignes de code : {html.escape(_m('ncloc'))}</div></div>
    <div class="card"><div class="label">Total issues extraites</div><div class="val">{report['summary']['total']}</div><div class="hint">B:{counts.get('BLOCKER', 0)} C:{counts.get('CRITICAL', 0)} M:{counts.get('MAJOR', 0)}</div></div>
  </div>

  <div class="cards" id="cardsNew" style="display:none;">
    <div class="card"><div class="label">Quality Gate Sonar</div><div class="val"><span class="pill {sonar_qg_cls}">{html.escape(sonar_qg)}</span></div></div>
    <div class="card"><div class="label">Couverture New Code</div><div class="val">{new_cov_str} <span class="pill {new_cov_cls}">Gate {qg.get('threshold', 80):.0f}%</span></div><div class="hint">Global : {cov_str}</div></div>
    <div class="card"><div class="label">Nouvelles Vulnerabilites</div><div class="val">{html.escape(nw_vulns_txt)} {_rating_badge(measures.get('new_security_rating'))}</div><div class="hint">Global : {html.escape(ov_vulns_txt)}</div></div>
    <div class="card"><div class="label">Nouveaux Bugs</div><div class="val">{html.escape(nw_bugs_txt)} {_rating_badge(measures.get('new_reliability_rating'))}</div><div class="hint">Global : {html.escape(ov_bugs_txt)}</div></div>
    <div class="card"><div class="label">Nouveaux Code Smells</div><div class="val">{html.escape(nw_smells_txt)} {_rating_badge(measures.get('new_maintainability_rating'))}</div><div class="hint">Global : {html.escape(ov_smells_txt)}</div></div>
    <div class="card"><div class="label">Nouveaux Hotspots</div><div class="val">{html.escape(nw_hs_txt)} {_rating_badge(measures.get('new_security_review_rating'))}</div><div class="hint">Global : {html.escape(ov_hs_txt)}</div></div>
    <div class="card"><div class="label">Duplications New Code</div><div class="val">{html.escape(nw_dup_txt)}</div><div class="hint">Nouvelles lignes : {html.escape(_m('new_lines'))}</div></div>
    <div class="card"><div class="label">Total Nouvelles issues</div><div class="val">{new_total}</div><div class="hint">B:{new_by_sev.get('BLOCKER', 0)} C:{new_by_sev.get('CRITICAL', 0)} M:{new_by_sev.get('MAJOR', 0)} / {report['summary']['total']} total</div></div>
  </div>

  <details style="margin: 10px 0 18px;" open>
    <summary style="cursor:pointer; font-size:13px; font-weight:700; color:#1e293b; margin-bottom:8px;">Tableau comparatif des métriques (Nouvelle version vs Total)</summary>
    <table style="margin-bottom:0;">
      <thead>
        <tr>
          <th>Métrique</th>
          <th>Nouvelle version (New Code)</th>
          <th>Total (Overall Code)</th>
        </tr>
      </thead>
      <tbody>
        <tr><td><strong>Quality Gate</strong></td><td><span class="pill {sonar_qg_cls}">{html.escape(sonar_qg)}</span></td><td><span class="pill {sonar_qg_cls}">{html.escape(sonar_qg)}</span></td></tr>
        <tr><td><strong>Couverture (Gate &ge; {qg.get('threshold', 80):.0f}%)</strong></td><td>{new_cov_str} <span class="pill {new_cov_cls}">Gate {qg.get('threshold', 80):.0f}%</span></td><td>{cov_str} <span class="pill {cov_cls}">{html.escape(qg.get('coverage_status', 'NO_DATA'))}</span></td></tr>
        <tr><td><strong>Vulnérabilités</strong></td><td>{html.escape(nw_vulns_txt)} {_rating_badge(measures.get('new_security_rating'))}</td><td>{html.escape(ov_vulns_txt)} {_rating_badge(measures.get('security_rating'))}</td></tr>
        <tr><td><strong>Bugs</strong></td><td>{html.escape(nw_bugs_txt)} {_rating_badge(measures.get('new_reliability_rating'))}</td><td>{html.escape(ov_bugs_txt)} {_rating_badge(measures.get('reliability_rating'))}</td></tr>
        <tr><td><strong>Code Smells</strong></td><td>{html.escape(nw_smells_txt)} {_rating_badge(measures.get('new_maintainability_rating'))}</td><td>{html.escape(ov_smells_txt)} {_rating_badge(measures.get('sqale_rating'))}</td></tr>
        <tr><td><strong>Security Hotspots</strong></td><td>{html.escape(nw_hs_txt)} {_rating_badge(measures.get('new_security_review_rating'))}</td><td>{html.escape(ov_hs_txt)} {_rating_badge(measures.get('security_review_rating'))}</td></tr>
        <tr><td><strong>Duplications</strong></td><td>{html.escape(nw_dup_txt)} (nouvelles lignes : {html.escape(_m('new_lines'))})</td><td>{html.escape(ov_dup_txt)} (lignes : {html.escape(_m('ncloc'))})</td></tr>
        <tr><td><strong>Total issues extraites</strong></td><td><strong>{new_total}</strong> <span class="muted">(B:{new_by_sev.get('BLOCKER', 0)} C:{new_by_sev.get('CRITICAL', 0)} M:{new_by_sev.get('MAJOR', 0)})</span></td><td><strong>{report['summary']['total']}</strong> <span class="muted">(B:{counts.get('BLOCKER', 0)} C:{counts.get('CRITICAL', 0)} M:{counts.get('MAJOR', 0)})</span></td></tr>
      </tbody>
    </table>
  </details>

  <h2>Anomalies detectees</h2>
  <div class="filter-bar">
    <select id="fPeriod" onchange="applyFilters()">
      <option value="all">Toutes periodes (Overall Code)</option>
      <option value="new">Nouvelles uniquement (New Code)</option>
      <option value="old">Anciennes / Existantes uniquement</option>
    </select>
    <select id="fType" onchange="applyFilters()">
      <option value="all">Tous types</option>
      <option value="VULNERABILITY">VULNERABILITY</option>
      <option value="BUG">BUG</option>
      <option value="CODE_SMELL">CODE_SMELL</option>
      <option value="SECURITY_HOTSPOT">SECURITY_HOTSPOT</option>
    </select>
    <select id="fSev" onchange="applyFilters()">
      <option value="all">Toutes severites</option>
      <option value="BLOCKER">BLOCKER</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="MAJOR">MAJOR</option>
      <option value="MINOR">MINOR</option>
      <option value="INFO">INFO</option>
    </select>
    <input type="text" id="fSearch" placeholder="Filtrer par regle, fichier ou description..." oninput="applyFilters()">
    <button type="button" class="btn-link" onclick="resetFilters()">Reinitialiser</button>
    <span class="filter-count" id="filterCount">{len(findings)} / {len(findings)} affichee(s)</span>
  </div>
  <table id="findingsTable">
    <thead>
      <tr><th>Severite</th><th>Type</th><th>Periode</th><th>Regle</th><th>Fichier:Ligne</th><th>Description</th><th>Sonar</th></tr>
    </thead>
    <tbody>
      {_render_findings_rows(findings, "Aucune anomalie detectee.")}
    </tbody>
  </table>

<script>
function setSonarView(mode) {{
  if (mode === "new_vuln") {{
    document.getElementById("fPeriod").value = "new";
    document.getElementById("fType").value = "VULNERABILITY";
  }} else {{
    document.getElementById("fPeriod").value = mode;
    if (document.getElementById("fType").value === "VULNERABILITY") {{
      document.getElementById("fType").value = "all";
    }}
  }}
  applyFilters();
}}

function applyFilters() {{
  const period = document.getElementById("fPeriod").value;
  const type = document.getElementById("fType").value;
  const sev = document.getElementById("fSev").value;
  const q = (document.getElementById("fSearch").value || "").trim().toLowerCase();
  const rows = document.querySelectorAll("#findingsTable tbody tr.finding-row");
  let shown = 0;
  rows.forEach(tr => {{
    const okP = (period === "all") || (tr.getAttribute("data-period") === period);
    const okT = (type === "all") || (tr.getAttribute("data-type") === type);
    const okS = (sev === "all") || (tr.getAttribute("data-sev") === sev);
    const okQ = !q || (tr.getAttribute("data-search") || "").includes(q);
    const vis = okP && okT && okS && okQ;
    tr.style.display = vis ? "" : "none";
    if (vis) shown++;
  }});
  document.getElementById("filterCount").textContent = shown + " / " + rows.length + " affichee(s)";
  const isNewVulnTab = (period === "new" && type === "VULNERABILITY");
  document.getElementById("tabOverall").classList.toggle("active", period === "all");
  document.getElementById("tabNewVuln").classList.toggle("active", isNewVulnTab);
  document.getElementById("tabNew").classList.toggle("active", period === "new" && !isNewVulnTab);
  document.getElementById("tabOld").classList.toggle("active", period === "old");
  document.getElementById("cardsOverall").style.display = (period === "new") ? "none" : "grid";
  document.getElementById("cardsNew").style.display = (period === "new") ? "grid" : "none";
}}

function resetFilters() {{
  document.getElementById("fPeriod").value = "all";
  document.getElementById("fType").value = "all";
  document.getElementById("fSev").value = "all";
  document.getElementById("fSearch").value = "";
  applyFilters();
}}
</script>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Exporte les mesures et anomalies SonarQube.")
    parser.add_argument("--sonar-url", default=os.environ.get("SONAR_HOST_URL", ""))
    parser.add_argument("--sonar-token", default=os.environ.get("SONAR_TOKEN", ""))
    parser.add_argument("--project-key", default=os.environ.get("SONAR_PROJECT_KEY", ""))
    parser.add_argument("--branch", default=os.environ.get("SONAR_BRANCH", ""))
    parser.add_argument("--types", default=os.environ.get("SONAR_TYPES", "VULNERABILITY,BUG,CODE_SMELL"))
    parser.add_argument("--severities", default=os.environ.get("SONAR_MIN_SEVERITIES", ""))
    parser.add_argument("--coverage-threshold", type=float, default=float(os.environ.get("SONAR_COVERAGE_THRESHOLD", "80")))
    parser.add_argument("--include-hotspots", action="store_true")
    parser.add_argument(
        "--wait-ce",
        action="store_true",
        help="Attend la fin de la tache Compute Engine SonarQube avant d'exporter",
    )
    parser.add_argument("--wait-timeout", type=int, default=180)
    parser.add_argument("--insecure", action="store_true", help="Desactive la verification TLS")
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()

    if not args.sonar_url or not args.sonar_token or not args.project_key:
        print(
            "[ERROR] SONAR_HOST_URL, SONAR_TOKEN et SONAR_PROJECT_KEY sont obligatoires.",
            file=sys.stderr,
        )
        return 1

    if args.wait_ce:
        wait_for_ce_task(
            base_url=args.sonar_url,
            token=args.sonar_token,
            project_key=args.project_key,
            timeout_seconds=args.wait_timeout,
            insecure=args.insecure,
        )

    branch = args.branch or None
    measures = fetch_measures(args.sonar_url, args.sonar_token, args.project_key, branch=branch, insecure=args.insecure)
    qg = evaluate_coverage_gate(measures, threshold=args.coverage_threshold)
    new_code_keys = _fetch_issue_keys_in_new_code(
        args.sonar_url, args.sonar_token, args.project_key, branch=branch, types=args.types, insecure=args.insecure
    )

    findings = fetch_issues(
        base_url=args.sonar_url,
        token=args.sonar_token,
        project_key=args.project_key,
        branch=branch,
        types=args.types,
        severities=args.severities or None,
        insecure=args.insecure,
        new_code_keys=new_code_keys,
    )

    if args.include_hotspots:
        new_hs_keys = _fetch_hotspot_keys_in_new_code(
            args.sonar_url, args.sonar_token, args.project_key, branch=branch, insecure=args.insecure
        )
        findings.extend(
            fetch_hotspots(
                base_url=args.sonar_url,
                token=args.sonar_token,
                project_key=args.project_key,
                branch=branch,
                insecure=args.insecure,
                new_hotspot_keys=new_hs_keys,
            )
        )

    sev_order = {"BLOCKER": 0, "CRITICAL": 1, "MAJOR": 2, "MINOR": 3, "INFO": 4}
    findings.sort(key=lambda x: (0 if x.get("is_new") else 1, sev_order.get(x["severity"], 99), x["file"], x.get("line") or 0))

    by_sev: Dict[str, int] = {}
    by_type: Dict[str, int] = {}
    for item in findings:
        s = item["severity"]
        t = item["type"]
        by_sev[s] = by_sev.get(s, 0) + 1
        by_type[t] = by_type.get(t, 0) + 1

    new_vulnerabilities = [f for f in findings if f.get("is_new") and f.get("type") == "VULNERABILITY"]

    links = build_sonar_links(args.sonar_url, args.project_key, branch=branch)
    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sonar_url": args.sonar_url,
        "links": links,
        "project_key": args.project_key,
        "branch": branch,
        "types": args.types,
        "git_commit": os.environ.get("CI_COMMIT_SHA", ""),
        "git_ref": os.environ.get("CI_COMMIT_REF_NAME", ""),
        "measures": measures,
        "quality_gate": qg,
        "summary": {
            "total": len(findings),
            "new_total": sum(1 for f in findings if f.get("is_new")),
            "new_vulnerabilities_count": len(new_vulnerabilities),
            "by_severity": by_sev,
            "by_type": by_type,
        },
        "new_vulnerabilities": new_vulnerabilities,
        "findings": findings,
    }

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    board_svg = generate_board_svg(report)
    (out_dir / "sonar-board-snapshot.svg").write_text(board_svg, encoding="utf-8")

    board_png = out_dir / "sonar-board.png"
    board_png_b64 = ""
    if try_capture_board_screenshot(links["dashboard"], board_png):
        board_png_b64 = base64.b64encode(board_png.read_bytes()).decode("ascii")

    (out_dir / "sonar-vulnerabilities.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    write_csv(out_dir / "sonar-vulnerabilities.csv", findings)
    write_html(out_dir / "sonar-vulnerabilities.html", report, board_svg=board_svg, board_png_b64=board_png_b64)

    print(
        f"[OK] Rapport SonarQube genere dans {out_dir} : "
        f"{len(findings)} anomalie(s) ({len(new_vulnerabilities)} nouvelle(s) vulnerabilite(s)), "
        f"couverture={qg['coverage'] if qg['coverage'] is not None else 'N/A'}% "
        f"(gate >= {qg['threshold']:.0f}% : {qg['coverage_status']}), "
        f"QG Sonar={qg['sonar_quality_gate']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
