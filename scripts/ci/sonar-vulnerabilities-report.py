#!/usr/bin/env python3
"""
Interroge l'API REST SonarQube pour extraire les vulnerabilites (et optionnellement
les Security Hotspots) d'un projet, puis genere des rapports JSON, CSV et HTML.
Sans dependance externe (Python 3 standard library uniquement).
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
from typing import Dict, List, Optional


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
    soit terminee avant d'interroger les vulnerabilites.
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


def fetch_vulnerabilities(
    base_url: str,
    token: str,
    project_key: str,
    branch: Optional[str],
    severities: Optional[str],
    statuses: str,
    insecure: bool,
) -> List[dict]:
    items = []
    page = 1
    page_size = 500

    while True:
        params = {
            "componentKeys": project_key,
            "types": "VULNERABILITY",
            "statuses": statuses,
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
                    "url": issue_url,
                }
            )

        total = data.get("total", len(items))
        if page * page_size >= total or not issues:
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
    items = []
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
        data = sonar_get(base_url, token, "/api/hotspots/search", params, insecure=insecure)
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
                    "url": hs_url,
                }
            )

        paging = data.get("paging", {})
        total = paging.get("total", len(items))
        if page * page_size >= total or not hotspots:
            break
        page += 1

    return items


def write_csv(path: Path, findings: List[dict]) -> None:
    fieldnames = ["key", "type", "severity", "status", "rule", "file", "line", "message", "creationDate", "url"]
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for item in findings:
            writer.writerow({k: item.get(k, "") for k in fieldnames})


def write_html(path: Path, report: dict) -> None:
    counts = report["summary"]["by_severity"]
    rows = []
    for item in report["findings"]:
        sev = item["severity"]
        rows.append(
            f"<tr>"
            f"<td><span class='sev sev-{sev.lower()}'>{html.escape(sev)}</span></td>"
            f"<td>{html.escape(item['type'])}</td>"
            f"<td><code>{html.escape(item['rule'])}</code></td>"
            f"<td><code>{html.escape(item['file'])}</code>{':' + str(item['line']) if item.get('line') else ''}</td>"
            f"<td>{html.escape(item['message'])}</td>"
            f"<td><a href='{html.escape(item['url'])}' target='_blank'>{html.escape(item['key'][:12])}</a></td>"
            f"</tr>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport Vulnerabilites SonarQube - {html.escape(report['project_key'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f9fafb; color: #1f2937; }}
  .cards {{ display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 20px; }}
  .card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px 16px; min-width: 120px; }}
  .card .label {{ font-size: 11px; color: #6b7280; text-transform: uppercase; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e7eb; font-size: 13px; vertical-align: top; }}
  th {{ background: #f3f4f6; }}
  .sev {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; color: #fff; }}
  .sev-blocker {{ background: #7f1d1d; }}
  .sev-critical {{ background: #dc2626; }}
  .sev-major {{ background: #ea580c; }}
  .sev-minor {{ background: #ca8a04; }}
  .sev-info {{ background: #2563eb; }}
</style>
</head>
<body>
  <h1>Rapport de Vulnerabilites SonarQube</h1>
  <p>Projet : <strong>{html.escape(report['project_key'])}</strong> | Branche : <code>{html.escape(report['branch'] or 'default')}</code> | Genere le {html.escape(report['generated_at'])}</p>

  <div class="cards">
    <div class="card"><div class="label">Total</div><div class="val">{report['summary']['total']}</div></div>
    <div class="card"><div class="label">Blocker</div><div class="val">{counts.get('BLOCKER', 0)}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val">{counts.get('CRITICAL', 0)}</div></div>
    <div class="card"><div class="label">Major</div><div class="val">{counts.get('MAJOR', 0)}</div></div>
    <div class="card"><div class="label">Minor</div><div class="val">{counts.get('MINOR', 0)}</div></div>
  </div>

  <table>
    <thead>
      <tr><th>Severite</th><th>Type</th><th>Regle</th><th>Fichier:Ligne</th><th>Description</th><th>Sonar</th></tr>
    </thead>
    <tbody>
      {''.join(rows) or '<tr><td colspan="6">Aucune vulnerabilite detectee.</td></tr>'}
    </tbody>
  </table>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Exporte les vulnerabilites SonarQube.")
    parser.add_argument("--sonar-url", default=os.environ.get("SONAR_HOST_URL", ""))
    parser.add_argument("--sonar-token", default=os.environ.get("SONAR_TOKEN", ""))
    parser.add_argument("--project-key", default=os.environ.get("SONAR_PROJECT_KEY", ""))
    parser.add_argument("--branch", default=os.environ.get("SONAR_BRANCH", ""))
    parser.add_argument("--severities", default=os.environ.get("SONAR_MIN_SEVERITIES", ""))
    parser.add_argument("--statuses", default="OPEN,CONFIRMED,REOPENED")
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
    findings = fetch_vulnerabilities(
        base_url=args.sonar_url,
        token=args.sonar_token,
        project_key=args.project_key,
        branch=branch,
        severities=args.severities or None,
        statuses=args.statuses,
        insecure=args.insecure,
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
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 99), x["file"], x.get("line") or 0))

    by_sev: Dict[str, int] = {}
    for item in findings:
        s = item["severity"]
        by_sev[s] = by_sev.get(s, 0) + 1

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sonar_url": args.sonar_url,
        "project_key": args.project_key,
        "branch": branch,
        "git_commit": os.environ.get("CI_COMMIT_SHA", ""),
        "git_ref": os.environ.get("CI_COMMIT_REF_NAME", ""),
        "summary": {
            "total": len(findings),
            "by_severity": by_sev,
        },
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
        f"[OK] Rapport Sonar genere : {len(findings)} element(s) "
        f"(BLOCKER={by_sev.get('BLOCKER', 0)}, CRITICAL={by_sev.get('CRITICAL', 0)}, "
        f"MAJOR={by_sev.get('MAJOR', 0)}, MINOR={by_sev.get('MINOR', 0)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
