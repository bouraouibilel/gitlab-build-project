#!/usr/bin/env python3
"""
Cree automatiquement des tickets dans GDA (MantisBT) pour les nouvelles vulnerabilites
detectees dans SonarQube.
  - Format du titre : [RQL][NOM-PROJET][Version][Composant] description du souci
  - Regroupement par regle SonarQube ('rule') active par defaut (desactivable via --no-group-by-rule)
  - Deduplication stricte sur les cles d'issues SonarQube ([SONAR:<key>])
Sans dependance externe (Python 3.6+ standard library uniquement).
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
from typing import Dict, List, Optional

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
SONAR_RULE_PATTERN = re.compile(r"\[SONAR-RULE:([^\]]+)\]")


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


def extract_component_name(finding: dict) -> str:
    """
    Extrait le nom du composant (module Maven ou nom de fichier) depuis un finding SonarQube.
    """
    file_path = (finding.get("file") or "").replace("\\", "/").strip("/")
    if file_path:
        if "/src/" in file_path:
            module_part = file_path.split("/src/", 1)[0].strip("/")
            if module_part:
                return module_part.split("/")[-1]
        parts = file_path.split("/")
        if len(parts) > 1 and parts[0] not in ("src", "main", "java", "resources", "webapp"):
            return parts[0]
        return os.path.splitext(parts[-1])[0]
    comp = (finding.get("component") or "").strip()
    if ":" in comp:
        return comp.split(":")[-1].split("/")[-1]
    return comp or "GLOBAL"


def resolve_project_label(report_meta: dict, explicit_name: str = "") -> str:
    name = (explicit_name or os.environ.get("APP_NAME") or "").strip()
    if name:
        return name.upper()
    pkey = (report_meta.get("project_key") or "").strip()
    if pkey:
        return pkey.split(":")[-1].upper()
    return "PROJET"


def resolve_version_label(report_meta: dict, explicit_version: str = "") -> str:
    return (
        (explicit_version or "").strip()
        or (os.environ.get("BUILD_VERSION") or "").strip()
        or (report_meta.get("git_ref") or "").strip()
        or (os.environ.get("CI_COMMIT_REF_NAME") or "").strip()
        or "N/A"
    )


def build_summary(
    project_label: str,
    version_label: str,
    component_label: str,
    description_text: str,
    max_desc_len: int = 90,
) -> str:
    clean_desc = re.sub(r"\s+", " ", (description_text or "Vulnerabilite detectee")).strip()
    if len(clean_desc) > max_desc_len:
        clean_desc = clean_desc[: max_desc_len - 3] + "..."
    return f"[RQL][{project_label}][{version_label}][{component_label}] {clean_desc}"


def build_ticket_payload(
    finding: dict,
    report_meta: dict,
    project_id: int,
    category: str,
    with_tags: bool,
    project_label: str,
    version_label: str,
) -> dict:
    key = finding["key"]
    severity = finding.get("severity", "MAJOR")
    rule = finding.get("rule", "N/A")
    comp = extract_component_name(finding)
    short_msg = finding.get("message", "Vulnerabilite detectee")

    summary = build_summary(
        project_label=project_label,
        version_label=version_label,
        component_label=comp,
        description_text=f"{rule} - {short_msg}" if rule and rule != "N/A" else short_msg,
    )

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
            f"- Projet : {project_label} (cle SonarQube : {report_meta.get('project_key', 'N/A')})",
            f"- Version : {version_label}",
            f"- Composant : {comp}",
            f"- Type : {finding.get('type', 'VULNERABILITY')}",
            f"- Severite SonarQube : {severity}",
            f"- Regle : {rule}",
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
            {"name": "rql"},
        ]

    return payload


def build_rule_group_payload(
    rule: str,
    group_findings: List[dict],
    report_meta: dict,
    project_id: int,
    category: str,
    with_tags: bool,
    project_label: str,
    version_label: str,
) -> dict:
    # Severite maximale parmi les occurrences du groupe
    max_sev = max(
        (f.get("severity", "MAJOR") for f in group_findings),
        key=lambda s: SEVERITY_RANK.get(s, 0),
    )

    components = sorted({extract_component_name(f) for f in group_findings if extract_component_name(f)})
    if len(components) == 1:
        comp_label = components[0]
    elif len(components) > 1:
        comp_label = f"MULTI ({len(components)})"
    else:
        comp_label = "GLOBAL"

    sample_msg = (group_findings[0].get("message") or "Vulnerabilite detectee").replace("\n", " ").strip()
    count = len(group_findings)
    desc_text = f"{rule} : {sample_msg} ({count} occurrence{'s' if count > 1 else ''})"

    summary = build_summary(
        project_label=project_label,
        version_label=version_label,
        component_label=comp_label,
        description_text=desc_text,
        max_desc_len=100,
    )

    pipeline_url = os.environ.get("CI_PIPELINE_URL", "N/A")
    git_ref = report_meta.get("git_ref") or os.environ.get("CI_COMMIT_REF_NAME", "N/A")
    git_sha = (report_meta.get("git_commit") or os.environ.get("CI_COMMIT_SHA", ""))[:10]
    issue_types = sorted({f.get("type", "VULNERABILITY") for f in group_findings})

    lines = [
        "Ticket regroupe par regle SonarQube (cree automatiquement suite a une analyse TMA).",
        "",
        f"- Marqueur regle : [SONAR-RULE:{rule}]",
        f"- Projet : {project_label} (cle SonarQube : {report_meta.get('project_key', 'N/A')})",
        f"- Version : {version_label}",
        f"- Composant(s) : {', '.join(components) if components else 'N/A'}",
        f"- Regle SonarQube : {rule}",
        f"- Type(s) : {', '.join(issue_types)}",
        f"- Severite maximale : {max_sev}",
        f"- Nombre de nouvelles occurrences : {count}",
        f"- Branche / Tag Git : {git_ref} ({git_sha})",
        f"- Pipeline GitLab CI : {pipeline_url}",
        "",
        "Occurrences detectees :",
    ]

    max_listed = 50
    for f in group_findings[:max_listed]:
        f_key = f.get("key", "")
        f_sev = f.get("severity", "MAJOR")
        f_loc = f.get("file", "N/A")
        if f.get("line"):
            f_loc = f"{f_loc}:{f['line']}"
        f_url = f.get("url", "")
        f_msg = re.sub(r"\s+", " ", f.get("message", "")).strip()
        lines.append(f"- [SONAR:{f_key}] [{f_sev}] {f_loc} — {f_msg}")
        if f_url:
            lines.append(f"  Lien : {f_url}")
    if count > max_listed:
        lines.append(f"... et {count - max_listed} autre(s) occurrence(s) (voir rapport SonarQube).")
        # Ajoute quand meme les marqueurs restants pour la deduplication stricte
        extra_markers = " ".join(f"[SONAR:{f.get('key', '')}]" for f in group_findings[max_listed:] if f.get("key"))
        if extra_markers:
            lines.append("")
            lines.append(f"Marqueurs supplementaires : {extra_markers}")

    payload = {
        "summary": summary,
        "description": "\n".join(lines),
        "project": {"id": project_id},
        "category": {"name": category},
        "severity": {"name": MANTIS_SEVERITY_MAP.get(max_sev, "major")},
        "priority": {"name": MANTIS_PRIORITY_MAP.get(max_sev, "normal")},
    }

    if with_tags:
        payload["tags"] = [
            {"name": "sonarqube"},
            {"name": "vulnerabilite"},
            {"name": "rql"},
        ]

    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Synchronise les vulnerabilites SonarQube vers GDA (MantisBT).")
    parser.add_argument("--report", default="reports/sonar-vulnerabilities.json")
    parser.add_argument("--mantis-url", default=os.environ.get("MANTIS_URL", ""))
    parser.add_argument("--mantis-token", default=os.environ.get("MANTIS_API_TOKEN", ""))
    parser.add_argument("--project-id", default=os.environ.get("MANTIS_PROJECT_ID", ""))
    parser.add_argument("--project-name", default=os.environ.get("APP_NAME", ""))
    parser.add_argument("--version", default=os.environ.get("BUILD_VERSION", ""))
    parser.add_argument("--category", default=os.environ.get("MANTIS_CATEGORY", "General"))
    parser.add_argument(
        "--min-severity",
        default=os.environ.get("MANTIS_MIN_SEVERITY", "MAJOR"),
        choices=["INFO", "MINOR", "MAJOR", "CRITICAL", "BLOCKER"],
    )
    parser.add_argument(
        "--group-by-rule",
        dest="group_by_rule",
        action="store_true",
        default=os.environ.get("MANTIS_GROUP_BY_RULE", "true").strip().lower() not in ("0", "false", "no"),
        help="Regroupe les occurrences par regle SonarQube ('rule') dans un meme ticket (actif par defaut)",
    )
    parser.add_argument(
        "--no-group-by-rule",
        dest="group_by_rule",
        action="store_false",
        help="Cree un ticket separe par occurrence au lieu de regrouper par regle",
    )
    parser.add_argument("--types", default=os.environ.get("MANTIS_TYPES", ""), help="Filtre les types Sonar (ex: VULNERABILITY)")
    parser.add_argument("--only-new", action="store_true", help="Ne traite que les nouvelles occurrences (is_new=true)")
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
    project_label = resolve_project_label(report, args.project_name)
    version_label = resolve_version_label(report, args.version)

    min_rank = SEVERITY_RANK[args.min_severity]
    allowed_types = {t.strip().upper() for t in (args.types or "").split(",") if t.strip()}
    by_type_counts: Dict[str, int] = {}
    new_count = 0
    for f in findings:
        ft = str(f.get("type", "UNKNOWN")).upper()
        by_type_counts[ft] = by_type_counts.get(ft, 0) + 1
        if f.get("is_new"):
            new_count += 1

    print(
        f"[INFO] Rapport charge : {len(findings)} anomalie(s) au total "
        f"(types={by_type_counts}, is_new=true: {new_count})."
    )
    print(
        f"[INFO] Filtres actifs : min_severity={args.min_severity}, "
        f"types={','.join(sorted(allowed_types)) if allowed_types else 'TOUS'}, "
        f"only_new={args.only_new}."
    )

    eligible = [
        f for f in findings
        if SEVERITY_RANK.get(f.get("severity", "INFO"), 0) >= min_rank
        and (not allowed_types or str(f.get("type", "")).upper() in allowed_types)
        and (not args.only_new or bool(f.get("is_new", False)))
    ]
    print(f"[INFO] Anomalies eligibles apres filtrage : {len(eligible)}.")
    if args.only_new and new_count == 0 and findings:
        print(
            "[WARN] Aucune anomalie n'est marquee 'is_new=true' dans le rapport SonarQube "
            "(periode 'New Code' absente ou vide). Passez MANTIS_ONLY_NEW_VULNERABILITIES='false' "
            "pour generer des tickets sur toutes les vulnerabilites ouvertes.",
            file=sys.stderr,
        )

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

    new_findings: List[dict] = []
    for finding in eligible:
        key = finding["key"]
        if key in existing_keys:
            skipped.append({"sonar_key": key, "mantis_id": existing_keys[key]})
        else:
            new_findings.append(finding)

    if args.group_by_rule:
        grouped: Dict[str, List[dict]] = {}
        for f in new_findings:
            rule_name = (f.get("rule") or "UNKNOWN_RULE").strip()
            grouped.setdefault(rule_name, []).append(f)

        print(
            f"[INFO] Regroupement par regle actif : {len(new_findings)} nouvelle(s) occurrence(s) "
            f"regroupee(s) en {len(grouped)} ticket(s)."
        )
        for rule_name, group_items in grouped.items():
            payload = build_rule_group_payload(
                rule=rule_name,
                group_findings=group_items,
                report_meta=report,
                project_id=project_id_int,
                category=args.category,
                with_tags=not args.no_tags,
                project_label=project_label,
                version_label=version_label,
            )
            group_keys = [f.get("key", "") for f in group_items]
            if args.dry_run:
                print(f"[DRY-RUN] Creerait le ticket (rule={rule_name}, n={len(group_items)}) : {payload['summary']}")
                created.append({
                    "rule": rule_name,
                    "sonar_keys": group_keys,
                    "count": len(group_items),
                    "mantis_id": None,
                    "summary": payload["summary"],
                    "dry_run": True,
                })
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
                print(f"[OK] Ticket Mantis #{mantis_id} cree pour la regle {rule_name} ({len(group_items)} occurrence(s))")
                created.append({
                    "rule": rule_name,
                    "sonar_keys": group_keys,
                    "count": len(group_items),
                    "mantis_id": mantis_id,
                    "summary": payload["summary"],
                })
            except Exception as exc:
                print(f"[ERROR] Echec creation ticket pour la regle {rule_name} : {exc}", file=sys.stderr)
                failed.append({"rule": rule_name, "sonar_keys": group_keys, "error": str(exc)})
    else:
        for finding in new_findings:
            key = finding["key"]
            payload = build_ticket_payload(
                finding=finding,
                report_meta=report,
                project_id=project_id_int,
                category=args.category,
                with_tags=not args.no_tags,
                project_label=project_label,
                version_label=version_label,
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
        "group_by_rule": args.group_by_rule,
        "project_name": project_label,
        "version": version_label,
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
        f"{len(created)} ticket(s) cree(s), {len(skipped)} occurrence(s) deja existante(s), {len(failed)} erreur(s)."
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
