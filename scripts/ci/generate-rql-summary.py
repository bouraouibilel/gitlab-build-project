#!/usr/bin/env python3
"""
Genere le rapport RQL consolide (Sommaire, Synthese, Volumetrie, Regles qualite,
Couverture TU 80%, Duplications, Dependances/SCA, Securite code, Audit IA/Diff,
Plan de remediation priorise et Statut GDA) a partir de tous les rapports disponibles
dans le repertoire de rapports du pipeline.
Sans dependance externe (Python 3.6+ standard library uniquement).
"""

import argparse
import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


def _load_json(path: Path) -> Optional[dict]:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def _build_remediation_plan(
    sonar: Optional[dict],
    deps: Optional[dict],
    ai_audit: Optional[dict],
) -> List[dict]:
    items: List[dict] = []

    if sonar:
        qg = sonar.get("quality_gate") or {}
        if qg.get("coverage_status") == "KO":
            items.append({
                "priority": "P1 - CRITIQUE",
                "area": "Couverture TU",
                "action": f"Augmenter la couverture de tests de {qg.get('coverage')}% vers >= {qg.get('threshold', 80)}%.",
            })
        new_vulns = sonar.get("new_vulnerabilities") or []
        if new_vulns:
            items.append({
                "priority": "P1 - CRITIQUE",
                "area": "Nouvelles vulnerabilites",
                "action": f"Corriger les {len(new_vulns)} nouvelle(s) vulnerabilite(s) detectee(s) dans SonarQube.",
            })
        by_sev = (sonar.get("summary") or {}).get("by_severity") or {}
        if by_sev.get("BLOCKER", 0) or by_sev.get("CRITICAL", 0):
            items.append({
                "priority": "P2 - ELEVEE",
                "area": "Qualite / Securite code",
                "action": f"Traiter {by_sev.get('BLOCKER', 0)} BLOCKER et {by_sev.get('CRITICAL', 0)} CRITICAL ouverts dans SonarQube.",
            })

    if deps:
        ds = deps.get("summary") or {}
        if ds.get("cve_count", 0) > 0:
            items.append({
                "priority": "P1 - CRITIQUE",
                "area": "Dependances / CVE",
                "action": f"Mettre a jour les dependances concernees par {ds['cve_count']} CVE.",
            })
        if ds.get("conflicts_count", 0) > 0:
            items.append({
                "priority": "P2 - ELEVEE",
                "area": "Dependances (conflits)",
                "action": f"Aligner les versions des {ds['conflicts_count']} dependance(s) en conflit inter-modules via dependencyManagement.",
            })
        if ds.get("duplicates_count", 0) > 0:
            items.append({
                "priority": "P3 - MOYENNE",
                "area": "Dependances (doublons)",
                "action": f"Supprimer les {ds['duplicates_count']} declaration(s) dupliquee(s) dans les pom.xml.",
            })

    if ai_audit:
        risk = (ai_audit.get("heuristics") or {}).get("risk_level", "LOW")
        if risk in ("CRITICAL", "HIGH"):
            items.append({
                "priority": "P2 - ELEVEE",
                "area": "Audit du delta (IA / heuristique)",
                "action": f"Effectuer une revue manuelle ciblee : risque delta evalue a {risk}.",
            })

    if not items:
        items.append({
            "priority": "INFO",
            "area": "Synthese",
            "action": "Aucune action critique detectee automatiquement.",
        })
    return items


def _top_rules(sonar: Optional[dict], limit: int = 12) -> List[tuple]:
    if not sonar:
        return []
    counts: Dict[str, int] = {}
    for f in sonar.get("findings") or []:
        r = f.get("rule") or "UNKNOWN"
        counts[r] = counts.get(r, 0) + 1
    return sorted(counts.items(), key=lambda x: x[1], reverse=True)[:limit]


def build_html(summary_data: dict) -> str:
    sonar = summary_data.get("sonar")
    diff = summary_data.get("diff")
    deps = summary_data.get("dependencies")
    ai_audit = summary_data.get("ai_audit")
    mantis = summary_data.get("mantis")
    plan = summary_data.get("remediation_plan") or []
    top_rules = summary_data.get("top_rules") or []

    sm = (sonar or {}).get("measures") or {}
    sqg = (sonar or {}).get("quality_gate") or {}
    ds = (deps or {}).get("summary") or {}
    dfs = (diff or {}).get("summary") or {}
    ms = mantis or {}

    plan_rows = "".join(
        f"<tr><td><strong>{html.escape(p['priority'])}</strong></td><td>{html.escape(p['area'])}</td><td>{html.escape(p['action'])}</td></tr>"
        for p in plan
    )
    rules_rows = "".join(
        f"<tr><td><code>{html.escape(r)}</code></td><td>{c}</td></tr>"
        for r, c in top_rules
    )

    cov_str = f"{sqg['coverage']:.1f}%" if sqg.get("coverage") is not None else "N/A"
    cov_badge = sqg.get("coverage_status", "NO_DATA")
    cov_cls = "ok" if cov_badge == "OK" else ("err" if cov_badge == "KO" else "neutral")

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport de Synthese RQL - {html.escape(summary_data['project_name'])} ({html.escape(summary_data['version'])})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; line-height: 1.5; }}
  header {{ background: #0f172a; color: #fff; padding: 20px 24px; border-radius: 12px; margin-bottom: 20px; }}
  header h1 {{ margin: 0 0 4px; font-size: 22px; }}
  header p {{ margin: 0; color: #94a3b8; font-size: 13px; }}
  nav.toc {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 18px; margin-bottom: 20px; font-size: 13px; }}
  nav.toc a {{ color: #2563eb; text-decoration: none; margin-right: 14px; }}
  section {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; }}
  h2 {{ margin: 0 0 12px; font-size: 16px; border-bottom: 1px solid #f1f5f9; padding-bottom: 6px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }}
  .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; }}
  .card .label {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 600; }}
  .card .val {{ font-size: 20px; font-weight: 700; margin-top: 3px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .ok {{ background: #dcfce7; color: #15803d; }}
  .err {{ background: #fee2e2; color: #b91c1c; }}
  .neutral {{ background: #e2e8f0; color: #334155; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; font-size: 12.5px; }}
  th {{ background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }}
</style>
</head>
<body>
  <header>
    <h1>Rapport de Synthese RQL — {html.escape(summary_data['project_name'])}</h1>
    <p>Version : <strong>{html.escape(summary_data['version'])}</strong> | Genere le {html.escape(summary_data['generated_at'])}</p>
  </header>

  <nav class="toc">
    <strong>Sommaire :</strong>
    <a href="#synthese">1. Synthese</a>
    <a href="#qualite">2. Qualite &amp; Regles</a>
    <a href="#couverture">3. Couverture &amp; Duplication</a>
    <a href="#dependances">4. Dependances / SCA</a>
    <a href="#securite">5. Securite &amp; Audit IA</a>
    <a href="#remediation">6. Plan de remediation</a>
    <a href="#gda">7. Tickets GDA</a>
  </nav>

  <section id="synthese">
    <h2>1. Synthese &amp; Volumetrie</h2>
    <div class="cards">
      <div class="card"><div class="label">Quality Gate Sonar</div><div class="val">{html.escape(sqg.get('sonar_quality_gate', 'N/A'))}</div></div>
      <div class="card"><div class="label">Couverture (Gate &ge; {sqg.get('threshold', 80):.0f}%)</div><div class="val">{cov_str} <span class="pill {cov_cls}">{cov_badge}</span></div></div>
      <div class="card"><div class="label">Lignes de code (NCLOC)</div><div class="val">{html.escape(str(sm.get('ncloc', 'N/A')))}</div></div>
      <div class="card"><div class="label">Delta Git</div><div class="val">{dfs.get('files_changed', 0)} fich. (+{dfs.get('insertions', 0)}/-{dfs.get('deletions', 0)})</div></div>
      <div class="card"><div class="label">Modules Maven</div><div class="val">{ds.get('modules_count', 'N/A')}</div></div>
    </div>
  </section>

  <section id="qualite">
    <h2>2. Regles de qualite de code</h2>
    <div class="cards" style="margin-bottom:12px;">
      <div class="card"><div class="label">Bugs</div><div class="val">{html.escape(str(sm.get('bugs', 'N/A')))}</div></div>
      <div class="card"><div class="label">Code Smells</div><div class="val">{html.escape(str(sm.get('code_smells', 'N/A')))}</div></div>
      <div class="card"><div class="label">Vulnerabilites</div><div class="val">{html.escape(str(sm.get('vulnerabilities', 'N/A')))}</div></div>
      <div class="card"><div class="label">Security Hotspots</div><div class="val">{html.escape(str(sm.get('security_hotspots', 'N/A')))}</div></div>
    </div>
    <table><thead><tr><th>Regle SonarQube (Top)</th><th>Occurrences</th></tr></thead><tbody>{rules_rows or '<tr><td colspan="2">Rapport Sonar non disponible.</td></tr>'}</tbody></table>
  </section>

  <section id="couverture">
    <h2>3. Couverture des tests unitaires &amp; Duplication</h2>
    <div class="cards">
      <div class="card"><div class="label">Couverture globale</div><div class="val">{cov_str}</div></div>
      <div class="card"><div class="label">Couverture nouveau code</div><div class="val">{html.escape(str(sm.get('new_coverage', 'N/A')))}%</div></div>
      <div class="card"><div class="label">Densite de duplication</div><div class="val">{html.escape(str(sm.get('duplicated_lines_density', 'N/A')))}%</div></div>
    </div>
  </section>

  <section id="dependances">
    <h2>4. Analyse des dependances &amp; SCA</h2>
    <div class="cards">
      <div class="card"><div class="label">Directes</div><div class="val">{ds.get('direct_deps_count', 'N/A')}</div></div>
      <div class="card"><div class="label">Transitives</div><div class="val">{ds.get('transitive_deps_count', 'N/A')}</div></div>
      <div class="card"><div class="label">Doublons</div><div class="val">{ds.get('duplicates_count', 'N/A')}</div></div>
      <div class="card"><div class="label">Conflits de versions</div><div class="val">{ds.get('conflicts_count', 'N/A')}</div></div>
      <div class="card"><div class="label">CVE detectees</div><div class="val">{ds.get('cve_count', 'N/A')}</div></div>
    </div>
  </section>

  <section id="securite">
    <h2>5. Securite du code &amp; Audit du delta (IA)</h2>
    <p>
      Nouvelles vulnerabilites SonarQube : <strong>{(sonar or {}).get('summary', {}).get('new_vulnerabilities_count', 'N/A')}</strong> |
      Niveau de risque delta (Audit IA / heuristique) : <strong>{html.escape(((ai_audit or {}).get('heuristics') or {}).get('risk_level', 'N/A'))}</strong>
      ({html.escape(str(len(((ai_audit or {}).get('heuristics') or {}).get('alerts') or [])))} alerte(s)).
    </p>
  </section>

  <section id="remediation">
    <h2>6. Plan de remediation priorise</h2>
    <table><thead><tr><th>Priorite</th><th>Domaine</th><th>Action recommandee</th></tr></thead><tbody>{plan_rows}</tbody></table>
  </section>

  <section id="gda">
    <h2>7. Synchronisation GDA / MantisBT</h2>
    <p>
      Tickets crees : <strong>{ms.get('created_count', 'N/A')}</strong> |
      Deja existants : <strong>{ms.get('skipped_count', 'N/A')}</strong> |
      Mode simulation (dry-run) : <strong>{ms.get('dry_run', 'N/A')}</strong>
    </p>
  </section>
</body>
</html>
"""


def build_markdown(summary_data: dict) -> str:
    lines = [
        f"# Rapport de Synthese RQL — {summary_data['project_name']} ({summary_data['version']})",
        "",
        f"- **Date** : {summary_data['generated_at']}",
        "",
        "## Plan de remediation priorise",
        "| Priorite | Domaine | Action |",
        "|---|---|---|",
    ]
    for p in summary_data.get("remediation_plan") or []:
        lines.append(f"| {p['priority']} | {p['area']} | {p['action']} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Genere le rapport RQL consolide.")
    parser.add_argument("--report-dir", default="reports")
    parser.add_argument("--project-name", default=os.environ.get("APP_NAME", "PROJET"))
    parser.add_argument("--version", default=os.environ.get("BUILD_VERSION", "N/A"))
    parser.add_argument("--output-dir", default="")
    args = parser.parse_args()

    rdir = Path(args.report_dir)
    out_dir = Path(args.output_dir) if args.output_dir else rdir
    out_dir.mkdir(parents=True, exist_ok=True)

    sonar = _load_json(rdir / "sonar-vulnerabilities.json")
    diff = _load_json(rdir / "diff-report.json")
    deps = _load_json(rdir / "dependencies-report.json")
    ai_audit = _load_json(rdir / "ai-diff-audit.json")
    mantis = _load_json(rdir / "mantis-sync-summary.json")

    plan = _build_remediation_plan(sonar, deps, ai_audit)
    summary_data = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project_name": args.project_name,
        "version": args.version,
        "sources_present": {
            "sonar": sonar is not None,
            "diff": diff is not None,
            "dependencies": deps is not None,
            "ai_audit": ai_audit is not None,
            "mantis": mantis is not None,
        },
        "sonar": sonar,
        "diff": diff,
        "dependencies": deps,
        "ai_audit": ai_audit,
        "mantis": mantis,
        "top_rules": _top_rules(sonar),
        "remediation_plan": plan,
    }

    (out_dir / "rql-summary-report.json").write_text(
        json.dumps({k: v for k, v in summary_data.items() if k not in ("sonar", "diff", "dependencies", "ai_audit", "mantis")}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "rql-summary-report.md").write_text(build_markdown(summary_data), encoding="utf-8")
    (out_dir / "rql-summary-report.html").write_text(build_html(summary_data), encoding="utf-8")

    print(
        f"[OK] Rapport de synthese RQL genere dans {out_dir}/ "
        f"(sources={summary_data['sources_present']}, {len(plan)} action(s) de remediation)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
