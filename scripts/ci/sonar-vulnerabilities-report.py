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
import ssl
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
    "ncloc",
    "reliability_rating",
    "security_rating",
    "sqale_rating",
    "security_review_rating",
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
    keys: Set[str] = set()
    page = 1
    page_size = 500
    while True:
        params = {
            "componentKeys": project_key,
            "types": types,
            "resolved": "false",
            "inNewCodePeriod": "true",
            "branch": branch,
            "ps": page_size,
            "p": page,
        }
        try:
            data = sonar_get(base_url, token, "/api/issues/search", params, insecure=insecure)
        except Exception as exc:
            print(f"[WARN] Impossible de filtrer inNewCodePeriod : {exc}", file=sys.stderr)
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
    return keys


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


def fetch_hotspots(
    base_url: str,
    token: str,
    project_key: str,
    branch: Optional[str],
    insecure: bool,
) -> List[dict]:
    items: List[dict] = []
    page = 1
    page_size = 500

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
                    "is_new": False,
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


def _render_findings_rows(items: List[dict], empty_msg: str) -> str:
    if not items:
        return f"<tr><td colspan='7'>{html.escape(empty_msg)}</td></tr>"
    rows = []
    for item in items:
        sev = item["severity"]
        new_badge = "<span class='pill qg-err'>NOUVEAU</span>" if item.get("is_new") else "<span class='pill qg-neutral'>Existant</span>"
        rows.append(
            f"<tr>"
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


def write_html(path: Path, report: dict) -> None:
    measures = report.get("measures") or {}
    qg = report.get("quality_gate") or {}
    counts = report["summary"]["by_severity"]
    by_type = report["summary"]["by_type"]
    new_vulns = report.get("new_vulnerabilities") or []

    cov_val = qg.get("coverage")
    cov_str = f"{cov_val:.1f}%" if cov_val is not None else "N/A"
    cov_cls = "qg-ok" if qg.get("coverage_status") == "OK" else ("qg-err" if qg.get("coverage_status") == "KO" else "qg-neutral")
    sonar_qg = qg.get("sonar_quality_gate", "UNKNOWN")
    sonar_qg_cls = "qg-ok" if sonar_qg == "OK" else ("qg-err" if sonar_qg == "ERROR" else "qg-warn")

    new_cov_val = qg.get("new_coverage")
    new_cov_str = f"{new_cov_val:.1f}%" if new_cov_val is not None else "N/A"

    doc = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport SonarQube - {html.escape(report['project_key'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
  h1, h2 {{ margin-bottom: 8px; }}
  .sub {{ color: #64748b; font-size: 13px; margin-bottom: 18px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 16px; }}
  .card .label {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 600; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; display: flex; align-items: center; gap: 8px; }}
  .card .hint {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .qg-ok {{ background: #dcfce7; color: #15803d; }}
  .qg-warn {{ background: #fef3c7; color: #b45309; }}
  .qg-err {{ background: #fee2e2; color: #b91c1c; }}
  .qg-neutral {{ background: #e2e8f0; color: #334155; }}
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
    Branche : <code>{html.escape(report['branch'] or 'default')}</code> |
    Types : <code>{html.escape(report['types'])}</code> |
    Genere le {html.escape(report['generated_at'])}
  </div>

  <h2>Mesures &amp; Quality Gate (page Mesures SonarQube)</h2>
  <div class="cards">
    <div class="card"><div class="label">Quality Gate Sonar</div><div class="val"><span class="pill {sonar_qg_cls}">{html.escape(sonar_qg)}</span></div></div>
    <div class="card"><div class="label">Couverture (Gate &ge; {qg.get('threshold', 80):.0f}%)</div><div class="val">{cov_str} <span class="pill {cov_cls}">{html.escape(qg.get('coverage_status', 'NO_DATA'))}</span></div><div class="hint">Nouveau code : {new_cov_str}</div></div>
    <div class="card"><div class="label">Vulnerabilites</div><div class="val">{html.escape(measures.get('vulnerabilities', str(by_type.get('VULNERABILITY', 0))))} {_rating_badge(measures.get('security_rating'))}</div><div class="hint">Nouvelles : {html.escape(measures.get('new_vulnerabilities', str(len(new_vulns))))}</div></div>
    <div class="card"><div class="label">Bugs</div><div class="val">{html.escape(measures.get('bugs', str(by_type.get('BUG', 0))))} {_rating_badge(measures.get('reliability_rating'))}</div><div class="hint">Nouveaux : {html.escape(measures.get('new_bugs', '-'))}</div></div>
    <div class="card"><div class="label">Code Smells</div><div class="val">{html.escape(measures.get('code_smells', str(by_type.get('CODE_SMELL', 0))))} {_rating_badge(measures.get('sqale_rating'))}</div><div class="hint">Nouveaux : {html.escape(measures.get('new_code_smells', '-'))}</div></div>
    <div class="card"><div class="label">Security Hotspots</div><div class="val">{html.escape(measures.get('security_hotspots', str(by_type.get('SECURITY_HOTSPOT', 0))))} {_rating_badge(measures.get('security_review_rating'))}</div><div class="hint">Nouveaux : {html.escape(measures.get('new_security_hotspots', '-'))}</div></div>
    <div class="card"><div class="label">Duplications</div><div class="val">{html.escape(measures.get('duplicated_lines_density', '-'))}%</div><div class="hint">Lignes de code : {html.escape(measures.get('ncloc', '-'))}</div></div>
    <div class="card"><div class="label">Total issues extraites</div><div class="val">{report['summary']['total']}</div><div class="hint">B:{counts.get('BLOCKER', 0)} C:{counts.get('CRITICAL', 0)} M:{counts.get('MAJOR', 0)}</div></div>
  </div>

  <h2>Nouvelles vulnerabilites ({len(new_vulns)})</h2>
  <table>
    <thead>
      <tr><th>Severite</th><th>Type</th><th>Statut</th><th>Regle</th><th>Fichier:Ligne</th><th>Description</th><th>Sonar</th></tr>
    </thead>
    <tbody>
      {_render_findings_rows(new_vulns, "Aucune nouvelle vulnerabilite sur la periode de nouveau code.")}
    </tbody>
  </table>

  <h2>Detail complet des anomalies ({report['summary']['total']})</h2>
  <table>
    <thead>
      <tr><th>Severite</th><th>Type</th><th>Statut</th><th>Regle</th><th>Fichier:Ligne</th><th>Description</th><th>Sonar</th></tr>
    </thead>
    <tbody>
      {_render_findings_rows(report['findings'], "Aucune anomalie detectee.")}
    </tbody>
  </table>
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
        findings.extend(
            fetch_hotspots(
                base_url=args.sonar_url,
                token=args.sonar_token,
                project_key=args.project_key,
                branch=branch,
                insecure=args.insecure,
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

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sonar_url": args.sonar_url,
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

    (out_dir / "sonar-vulnerabilities.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    write_csv(out_dir / "sonar-vulnerabilities.csv", findings)
    write_html(out_dir / "sonar-vulnerabilities.html", report)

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
