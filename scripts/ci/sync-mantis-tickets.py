#!/usr/bin/env python3
"""
Cree automatiquement un ticket dans GDA (MantisBT) pour chaque nouvelle vulnerabilite
detectee dans SonarQube, avec deduplication stricte sur la cle d'issue SonarQube ([SONAR:<key>]).
Sans dependance externe (Python 3 standard library uniquement).
"""

import argparse
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

SEVERITY_RANK = {"INFO": 0, "MINOR": 1, "MAJOR": 2, "CRITICAL": 3, "BLOCKER": 4}

# Mapping SonarQube -> MantisBT (noms standards MantisBT)
MANTIS_SEVERITY_MAP = {
    "BLOCKER": "block",
    "CRITICAL": "crash",
    "MAJOR": "major",
    "MINOR": "minor",
    "INFO": "trivial",
}

MANTIS_PRIORITY_MAP = {
    "BLOCKER": "immediate",
    "CRITICAL": "urgent",
    "MAJOR": "high",
    "MINOR": "normal",
    "INFO": "low",
}

SONAR_KEY_PATTERN = re.compile(r"\[SONAR:([A-Za-z0-9_\-]+)\]")


def mantis_request(
    base_url: str,
    token: str,
    method: str,
    endpoint: str,
    payload: Optional[dict] = None,
    params: Optional[dict] = None,
    insecure: bool = False,
) -> dict:
    url = f"{base_url.rstrip('/')}{endpoint}"
    if params:
        url += "?" + urllib.parse.urlencode(params)

    data = None
    headers = {
        "Authorization": token,
        "Accept": "application/json",
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ctx = ssl._create_unverified_context() if insecure else None

    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"MantisBT HTTP {exc.code} sur {method} {endpoint}: {body}") from exc


def fetch_existing_sonar_keys(
    base_url: str, token: str, project_id: str, insecure: bool, max_pages: int = 500
) -> Dict[str, int]:
    """
    Retourne un dictionnaire {sonar_key: mantis_issue_id} pour tous les tickets existants
    du projet MantisBT contenant le marqueur [SONAR:<key>].
    """
    existing: Dict[str, int] = {}
    page_size = 100

    for page in range(1, max_pages + 1):
        params = {
            "project_id": project_id,
            "page_size": page_size,
            "page": page,
        }
        data = mantis_request(
            base_url, token, "GET", "/api/rest/issues", params=params, insecure=insecure
        )
        issues = data.get("issues", [])
        if not issues:
            break

        for issue in issues:
            issue_id = issue.get("id")
            text = f"{issue.get('summary', '')}\n{issue.get('description', '')}"
            for match in SONAR_KEY_PATTERN.finditer(text):
                existing[match.group(1)] = issue_id

        if len(issues) < page_size:
            break

    return existing


def build_ticket_payload(
    finding: dict,
    report_meta: dict,
    project_id: int,
    category: str,
    with_tags: bool,
) -> dict:
    key = finding["key"]
    severity = finding.get("severity", "MAJOR")
    short_msg = finding.get("message", "Vulnerabilite detectee").replace("\n", " ").strip()
    if len(short_msg) > 90:
        short_msg = short_msg[:87] + "..."

    summary = f"[SONAR:{key}] [{severity}] {short_msg}"

    file_loc = finding.get("file", "N/A")
    if finding.get("line"):
        file_loc = f"{file_loc}:{finding['line']}"

    pipeline_url = os.environ.get("CI_PIPELINE_URL", "N/A")
    git_ref = report_meta.get("git_ref") or os.environ.get("CI_COMMIT_REF_NAME", "N/A")
    git_sha = (report_meta.get("git_commit") or os.environ.get("CI_COMMIT_SHA", ""))[:10]

    description = "\n".join(
        [
            "Ticket cree automatiquement suite a une analyse SonarQube (livraison TMA).",
            "",
            f"- Marqueur de deduplication : [SONAR:{key}]",
            f"- Projet SonarQube : {report_meta.get('project_key', 'N/A')}",
            f"- Type : {finding.get('type', 'VULNERABILITY')}",
            f"- Severite SonarQube : {severity}",
            f"- Regle : {finding.get('rule', 'N/A')}",
            f"- Fichier / Ligne : {file_loc}",
            f"- Branche / Tag Git : {git_ref} ({git_sha})",
            f"- Lien SonarQube : {finding.get('url', 'N/A')}",
            f"- Pipeline GitLab CI : {pipeline_url}",
            "",
            "Detail du message SonarQube :",
            finding.get("message", ""),
        ]
    )

    payload = {
        "summary": summary,
        "description": description,
        "project": {"id": project_id},
        "category": {"name": category},
        "severity": {"name": MANTIS_SEVERITY_MAP.get(severity, "major")},
        "priority": {"name": MANTIS_PRIORITY_MAP.get(severity, "normal")},
    }

    if with_tags:
        payload["tags"] = [
            {"name": "sonarqube"},
            {"name": "vulnerabilite"},
            {"name": "tma"},
        ]

    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Synchronise les vulnerabilites SonarQube vers GDA (MantisBT).")
    parser.add_argument("--report", default="reports/sonar-vulnerabilities.json")
    parser.add_argument("--mantis-url", default=os.environ.get("MANTIS_URL", ""))
    parser.add_argument("--mantis-token", default=os.environ.get("MANTIS_API_TOKEN", ""))
    parser.add_argument("--project-id", default=os.environ.get("MANTIS_PROJECT_ID", ""))
    parser.add_argument("--category", default=os.environ.get("MANTIS_CATEGORY", "General"))
    parser.add_argument(
        "--min-severity",
        default=os.environ.get("MANTIS_MIN_SEVERITY", "MAJOR"),
        choices=["INFO", "MINOR", "MAJOR", "CRITICAL", "BLOCKER"],
    )
    parser.add_argument("--no-tags", action="store_true", help="Ne pas envoyer de tags MantisBT")
    parser.add_argument("--insecure", action="store_true", help="Desactive la verification TLS")
    parser.add_argument("--dry-run", action="store_true", help="Simule sans creer de tickets")
    parser.add_argument("--output", default="reports/mantis-sync-summary.json")
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.exists():
        print(f"[ERROR] Rapport introuvable : {report_path}", file=sys.stderr)
        return 1

    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = report.get("findings", [])

    min_rank = SEVERITY_RANK[args.min_severity]
    eligible = [f for f in findings if SEVERITY_RANK.get(f.get("severity", "INFO"), 0) >= min_rank]

    if not args.dry_run and (not args.mantis_url or not args.mantis_token or not args.project_id):
        print(
            "[ERROR] MANTIS_URL, MANTIS_API_TOKEN et MANTIS_PROJECT_ID sont obligatoires.",
            file=sys.stderr,
        )
        return 1

    existing_keys: Dict[str, int] = {}
    if args.mantis_url and args.mantis_token and args.project_id:
        print(f"[INFO] Recuperation des tickets existants sur MantisBT (projet {args.project_id}) ...")
        existing_keys = fetch_existing_sonar_keys(
            args.mantis_url, args.mantis_token, args.project_id, insecure=args.insecure
        )
        print(f"[INFO] {len(existing_keys)} cle(s) SonarQube deja referencee(s) dans MantisBT.")

    created = []
    skipped = []
    failed = []

    project_id_int = int(args.project_id) if str(args.project_id).isdigit() else 0

    for finding in eligible:
        key = finding["key"]
        if key in existing_keys:
            skipped.append({"sonar_key": key, "mantis_id": existing_keys[key]})
            continue

        payload = build_ticket_payload(
            finding=finding,
            report_meta=report,
            project_id=project_id_int,
            category=args.category,
            with_tags=not args.no_tags,
        )

        if args.dry_run:
            print(f"[DRY-RUN] Creerait le ticket : {payload['summary']}")
            created.append({"sonar_key": key, "mantis_id": None, "summary": payload["summary"], "dry_run": True})
            continue

        try:
            resp = mantis_request(
                args.mantis_url,
                args.mantis_token,
                "POST",
                "/api/rest/issues",
                payload=payload,
                insecure=args.insecure,
            )
            mantis_id = resp.get("issue", {}).get("id")
            print(f"[OK] Ticket Mantis #{mantis_id} cree pour [SONAR:{key}]")
            created.append({"sonar_key": key, "mantis_id": mantis_id, "summary": payload["summary"]})
        except Exception as exc:
            print(f"[ERROR] Echec creation ticket pour [SONAR:{key}] : {exc}", file=sys.stderr)
            failed.append({"sonar_key": key, "error": str(exc)})

    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dry_run": args.dry_run,
        "min_severity": args.min_severity,
        "total_findings": len(findings),
        "eligible_findings": len(eligible),
        "created_count": len(created),
        "skipped_count": len(skipped),
        "failed_count": len(failed),
        "created": created,
        "skipped": skipped,
        "failed": failed,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(
        f"[OK] Synchronisation MantisBT terminee : "
        f"{len(created)} cree(s), {len(skipped)} deja existant(s), {len(failed)} erreur(s)."
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
