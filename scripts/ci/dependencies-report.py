#!/usr/bin/env python3
"""
Analyse des dependances Maven / SCA pour les rapports RQL :
  - Dependances directes et transitives (via pom.xml + mvn dependency:tree si disponible)
  - Dependances dupliquees et conflits de versions entre modules
  - Vulnerabilites connues / CVE (via rapport OWASP Dependency-Check ou Trivy si present)
  - Graphe de dependances (export Graphviz DOT + visualisation HTML)
  - Export dependencies-report.json, dependencies-report.html, dependencies-report.md, dependencies.dot
Sans dependance externe (Python 3.6+ standard library uniquement).
"""

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _child_text(el: ET.Element, name: str) -> str:
    for c in el:
        if _local_tag(c.tag) == name:
            return (c.text or "").strip()
    return ""


def _resolve_props(val: str, props: Dict[str, str]) -> str:
    if not val:
        return ""
    for _ in range(3):
        new_val = re.sub(
            r"\$\{([^}]+)\}",
            lambda m: props.get(m.group(1), m.group(0)),
            val,
        )
        if new_val == val:
            break
        val = new_val
    return val


def parse_pom_recursive(
    pom_path: Path,
    parent_props: Optional[Dict[str, str]] = None,
    visited: Optional[Set[Path]] = None,
) -> Tuple[List[dict], List[dict], List[dict]]:
    """
    Parse un pom.xml et ses sous-modules.
    Retourne (modules_info, dependencies, mgmt_dependencies).
    """
    if visited is None:
        visited = set()
    real_pom = pom_path.resolve()
    if real_pom in visited or not real_pom.exists():
        return [], [], []
    visited.add(real_pom)

    try:
        root = ET.parse(str(real_pom)).getroot()
    except Exception as exc:
        print(f"[WARN] Impossible de parser {real_pom} : {exc}", file=sys.stderr)
        return [], [], []

    props = dict(parent_props or {})
    gid = _child_text(root, "groupId")
    aid = _child_text(root, "artifactId")
    ver = _child_text(root, "version")
    for c in root:
        if _local_tag(c.tag) == "parent":
            if not gid:
                gid = _child_text(c, "groupId")
            if not ver:
                ver = _child_text(c, "version")
        elif _local_tag(c.tag) == "properties":
            for prop in c:
                props[_local_tag(prop.tag)] = (prop.text or "").strip()

    if ver:
        props.setdefault("project.version", ver)
        props.setdefault("version", ver)
    if gid:
        props.setdefault("project.groupId", gid)

    module_name = aid or real_pom.parent.name
    modules_info: List[dict] = [{
        "name": module_name,
        "groupId": gid,
        "artifactId": aid,
        "version": ver,
        "pom": str(real_pom),
    }]
    deps: List[dict] = []
    mgmt_deps: List[dict] = []

    def _extract_deps(parent_el: ET.Element, target: List[dict], is_mgmt: bool) -> None:
        for d in parent_el:
            if _local_tag(d.tag) != "dependency":
                continue
            dg = _resolve_props(_child_text(d, "groupId"), props)
            da = _resolve_props(_child_text(d, "artifactId"), props)
            dv = _resolve_props(_child_text(d, "version"), props)
            ds = _child_text(d, "scope") or "compile"
            if dg and da:
                target.append({
                    "module": module_name,
                    "groupId": dg,
                    "artifactId": da,
                    "coord": f"{dg}:{da}",
                    "version": dv or "(managed)",
                    "scope": ds,
                    "managed": is_mgmt,
                })

    for c in root:
        t = _local_tag(c.tag)
        if t == "dependencies":
            _extract_deps(c, deps, False)
        elif t == "dependencyManagement":
            for sub in c:
                if _local_tag(sub.tag) == "dependencies":
                    _extract_deps(sub, mgmt_deps, True)
        elif t == "modules":
            for mod in c:
                if _local_tag(mod.tag) == "module":
                    mod_rel = (mod.text or "").strip()
                    if mod_rel:
                        sub_pom = real_pom.parent / mod_rel / "pom.xml"
                        sm, sd, smd = parse_pom_recursive(sub_pom, props, visited)
                        modules_info.extend(sm)
                        deps.extend(sd)
                        mgmt_deps.extend(smd)

    return modules_info, deps, mgmt_deps


def detect_duplicates_and_conflicts(deps: List[dict]) -> Tuple[List[dict], List[dict]]:
    """
    Detecte :
      - duplicated : meme coord declare plusieurs fois dans le meme module
      - version_conflicts : meme coord avec des versions explicites differentes entre modules
    """
    by_mod_coord: Dict[Tuple[str, str], List[dict]] = {}
    by_coord_versions: Dict[str, Dict[str, List[str]]] = {}

    for d in deps:
        if d.get("managed"):
            continue
        key = (d["module"], d["coord"])
        by_mod_coord.setdefault(key, []).append(d)
        ver = d.get("version") or ""
        if ver and ver != "(managed)" and "${" not in ver:
            by_coord_versions.setdefault(d["coord"], {}).setdefault(ver, [])
            if d["module"] not in by_coord_versions[d["coord"]][ver]:
                by_coord_versions[d["coord"]][ver].append(d["module"])

    duplicates: List[dict] = []
    for (mod, coord), items in sorted(by_mod_coord.items()):
        if len(items) > 1:
            duplicates.append({
                "module": mod,
                "coord": coord,
                "count": len(items),
                "versions": sorted({i["version"] for i in items}),
            })

    conflicts: List[dict] = []
    for coord, ver_map in sorted(by_coord_versions.items()):
        if len(ver_map) > 1:
            conflicts.append({
                "coord": coord,
                "versions": {v: mods for v, mods in sorted(ver_map.items())},
            })

    return duplicates, conflicts


def run_maven_dependency_tree(mvn_dir: Path, maven_profiles: str = "") -> Tuple[List[dict], List[Tuple[str, str]]]:
    """
    Tente d'executer 'mvn dependency:tree' en mode batch (non bloquant si hors-ligne).
    Retourne (transitive_list, edges).
    """
    mvn_bin = shutil.which("mvn")
    if not mvn_bin:
        return [], []

    cmd = [mvn_bin, "-B", "-o", "dependency:tree"]
    if maven_profiles:
        cmd.extend(["-P", maven_profiles])

    try:
        res = subprocess.run(
            cmd,
            cwd=str(mvn_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=120,
        )
    except Exception as exc:
        print(f"[WARN] mvn dependency:tree ignore : {exc}", file=sys.stderr)
        return [], []

    if res.returncode != 0:
        print("[INFO] mvn dependency:tree hors-ligne non disponible — utilisation de l'analyse statique pom.xml.")
        return [], []

    transitive: List[dict] = []
    edges: List[Tuple[str, str]] = []
    cur_module = ""
    stack: List[Tuple[int, str]] = []
    seen_coords: Set[Tuple[str, str]] = set()

    for raw in res.stdout.splitlines():
        line = re.sub(r"^\[INFO\]\s*", "", raw)
        if line.startswith("Building "):
            cur_module = line.split()[1] if len(line.split()) > 1 else cur_module
            stack = []
            continue
        m = re.match(r"^([|\\+\-\s]*)([A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+:[^:\s]+:[^:\s]+(?::[^:\s]+)?)$", line)
        if not m:
            continue
        prefix, coord_full = m.group(1), m.group(2)
        depth = len(prefix) // 3
        parts = coord_full.split(":")
        if len(parts) < 4:
            continue
        dg, da, dv = parts[0], parts[1], parts[3]
        scope = parts[4] if len(parts) >= 5 else "compile"
        coord = f"{dg}:{da}"
        while stack and stack[-1][0] >= depth:
            stack.pop()
        if stack:
            parent_coord = stack[-1][1]
            edges.append((parent_coord, coord))
        stack.append((depth, coord))
        if depth >= 2 and (cur_module, coord) not in seen_coords:
            seen_coords.add((cur_module, coord))
            transitive.append({
                "module": cur_module or "root",
                "coord": coord,
                "version": dv,
                "scope": scope,
                "depth": depth,
            })

    return transitive, edges


def load_cve_findings(mvn_dir: Path, explicit_path: str = "") -> List[dict]:
    """
    Charge les vulnerabilites CVE depuis un rapport OWASP Dependency-Check ou Trivy existant.
    """
    candidates: List[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    candidates.extend([
        mvn_dir / "target" / "dependency-check-report.json",
        mvn_dir / "dependency-check-report.json",
        mvn_dir / "trivy-report.json",
        mvn_dir / "reports" / "trivy-report.json",
    ])

    findings: List[dict] = []
    for cand in candidates:
        if not cand.exists():
            continue
        try:
            data = json.loads(cand.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue

        # Format OWASP Dependency-Check
        if "dependencies" in data and isinstance(data["dependencies"], list):
            for dep in data["dependencies"]:
                fname = dep.get("fileName", "")
                for vuln in dep.get("vulnerabilities") or []:
                    findings.append({
                        "source": "OWASP Dependency-Check",
                        "cve": vuln.get("name", ""),
                        "severity": str(vuln.get("severity", "UNKNOWN")).upper(),
                        "package": fname,
                        "description": (vuln.get("description") or "")[:240],
                    })
            return findings

        # Format Trivy JSON
        if "Results" in data and isinstance(data["Results"], list):
            for res in data["Results"]:
                target = res.get("Target", "")
                for vuln in res.get("Vulnerabilities") or []:
                    findings.append({
                        "source": "Trivy",
                        "cve": vuln.get("VulnerabilityID", ""),
                        "severity": str(vuln.get("Severity", "UNKNOWN")).upper(),
                        "package": f"{vuln.get('PkgName', '')} {vuln.get('InstalledVersion', '')}".strip() or target,
                        "fixed_version": vuln.get("FixedVersion", ""),
                        "description": (vuln.get("Title") or vuln.get("Description") or "")[:240],
                    })
            return findings

    return findings


def build_dot_graph(modules: List[dict], deps: List[dict]) -> str:
    mod_artifacts = {m["artifactId"] for m in modules if m.get("artifactId")}
    lines = ["digraph dependencies {", '  rankdir=LR;', '  node [shape=box, style=rounded, fontname="Arial"];']
    seen_edges: Set[Tuple[str, str]] = set()
    for d in deps:
        src = d["module"]
        dst = d["artifactId"] if d["artifactId"] in mod_artifacts else d["coord"]
        if src == dst or (src, dst) in seen_edges:
            continue
        seen_edges.add((src, dst))
        lines.append(f'  "{src}" -> "{dst}";')
    lines.append("}")
    return "\n".join(lines)


def build_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Rapport d'analyse des dependances (Maven / SCA)",
        "",
        f"- **Date** : {report['generated_at']}",
        f"- **Modules analyses** : {s['modules_count']}",
        f"- **Dependances directes** : {s['direct_deps_count']}",
        f"- **Dependances transitives** : {s['transitive_deps_count']}",
        f"- **Doublons (meme module)** : {s['duplicates_count']}",
        f"- **Conflits de versions (inter-modules)** : {s['conflicts_count']}",
        f"- **CVE detectees** : {s['cve_count']}",
        "",
    ]
    if report["conflicts"]:
        lines.append("## Conflits de versions")
        lines.append("| Dependance | Versions (modules) |")
        lines.append("|---|---|")
        for c in report["conflicts"][:50]:
            ver_txt = ", ".join(f"{v} ({','.join(ms)})" for v, ms in c["versions"].items())
            lines.append(f"| `{c['coord']}` | {ver_txt} |")
        lines.append("")
    if report["duplicates"]:
        lines.append("## Dependances dupliquees")
        lines.append("| Module | Dependance | Occurrences | Versions |")
        lines.append("|---|---|---|---|")
        for d in report["duplicates"][:50]:
            lines.append(f"| `{d['module']}` | `{d['coord']}` | {d['count']} | {', '.join(d['versions'])} |")
        lines.append("")
    if report["cves"]:
        lines.append("## Vulnerabilites connues (CVE)")
        lines.append("| Severite | CVE | Package | Source |")
        lines.append("|---|---|---|---|")
        for cve in report["cves"][:50]:
            lines.append(f"| {cve['severity']} | `{cve['cve']}` | `{cve['package']}` | {cve['source']} |")
        lines.append("")
    return "\n".join(lines)


def build_html(report: dict) -> str:
    s = report["summary"]
    dup_rows = "".join(
        f"<tr><td><code>{html.escape(d['module'])}</code></td><td><code>{html.escape(d['coord'])}</code></td>"
        f"<td>{d['count']}</td><td>{html.escape(', '.join(d['versions']))}</td></tr>"
        for d in report["duplicates"]
    )
    conf_rows = "".join(
        f"<tr><td><code>{html.escape(c['coord'])}</code></td>"
        f"<td>{html.escape(' | '.join(f'{v} ({chr(44).join(ms)})' for v, ms in c['versions'].items()))}</td></tr>"
        for c in report["conflicts"]
    )
    cve_rows = "".join(
        f"<tr><td><span class='pill'>{html.escape(c['severity'])}</span></td><td><code>{html.escape(c['cve'])}</code></td>"
        f"<td><code>{html.escape(c['package'])}</code></td><td>{html.escape(c.get('description', ''))}</td></tr>"
        for c in report["cves"]
    )
    trans_rows = "".join(
        f"<tr><td><code>{html.escape(t['module'])}</code></td><td><code>{html.escape(t['coord'])}</code></td>"
        f"<td>{html.escape(t['version'])}</td><td>{html.escape(t['scope'])}</td><td>{t['depth']}</td></tr>"
        for t in report["transitive_deps"][:200]
    )
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport Dependances Maven / SCA</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 16px; }}
  .card .label {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 600; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; margin-bottom: 24px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; font-size: 12.5px; }}
  th {{ background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }}
  .pill {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #fee2e2; color: #b91c1c; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; }}
</style>
</head>
<body>
  <h1>Analyse des Dependances &amp; SCA</h1>
  <p style="color:#64748b;font-size:13px;">Genere le {html.escape(report['generated_at'])} — Repertoire : <code>{html.escape(report['project_dir'])}</code></p>
  <div class="cards">
    <div class="card"><div class="label">Modules</div><div class="val">{s['modules_count']}</div></div>
    <div class="card"><div class="label">Directes</div><div class="val">{s['direct_deps_count']}</div></div>
    <div class="card"><div class="label">Transitives</div><div class="val">{s['transitive_deps_count']}</div></div>
    <div class="card"><div class="label">Doublons</div><div class="val">{s['duplicates_count']}</div></div>
    <div class="card"><div class="label">Conflits ver.</div><div class="val">{s['conflicts_count']}</div></div>
    <div class="card"><div class="label">CVE</div><div class="val">{s['cve_count']}</div></div>
  </div>
  <h2>Conflits de versions ({s['conflicts_count']})</h2>
  <table><thead><tr><th>Dependance</th><th>Versions par module</th></tr></thead><tbody>{conf_rows or '<tr><td colspan="2">Aucun conflit detecte.</td></tr>'}</tbody></table>
  <h2>Dependances dupliquees ({s['duplicates_count']})</h2>
  <table><thead><tr><th>Module</th><th>Dependance</th><th>Occurrences</th><th>Versions</th></tr></thead><tbody>{dup_rows or '<tr><td colspan="4">Aucun doublon detecte.</td></tr>'}</tbody></table>
  <h2>Vulnerabilites connues / CVE ({s['cve_count']})</h2>
  <table><thead><tr><th>Severite</th><th>CVE</th><th>Package</th><th>Description</th></tr></thead><tbody>{cve_rows or '<tr><td colspan="4">Aucun rapport CVE (OWASP Dependency-Check / Trivy) trouve.</td></tr>'}</tbody></table>
  <h2>Dependances transitives ({s['transitive_deps_count']})</h2>
  <table><thead><tr><th>Module</th><th>Dependance</th><th>Version</th><th>Scope</th><th>Profondeur</th></tr></thead><tbody>{trans_rows or '<tr><td colspan="5">Non calculees (mvn dependency:tree hors-ligne indisponible).</td></tr>'}</tbody></table>
  <h2>Graphe de dependances (format Graphviz DOT)</h2>
  <pre>{html.escape(report['dot_graph'])}</pre>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyse des dependances Maven / SCA.")
    parser.add_argument("--project-dir", default=".")
    parser.add_argument("--pom-subdir", default=os.environ.get("POM_SUBDIR", ""))
    parser.add_argument("--maven-profiles", default=os.environ.get("MAVEN_PROFILES", ""))
    parser.add_argument("--cve-report", default="")
    parser.add_argument("--skip-mvn", action="store_true")
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()

    proj_dir = Path(args.project_dir)
    sub = (args.pom_subdir or "").strip().strip("/")
    mvn_dir = proj_dir / sub if sub else proj_dir
    root_pom = mvn_dir / "pom.xml"
    if not root_pom.exists():
        root_pom = proj_dir / "pom.xml"
        mvn_dir = proj_dir

    modules: List[dict] = []
    deps: List[dict] = []
    mgmt_deps: List[dict] = []
    if root_pom.exists():
        modules, deps, mgmt_deps = parse_pom_recursive(root_pom)
    else:
        print(f"[WARN] Aucun pom.xml trouve dans {mvn_dir}.", file=sys.stderr)

    duplicates, conflicts = detect_duplicates_and_conflicts(deps)
    transitive: List[dict] = []
    if not args.skip_mvn and root_pom.exists():
        transitive, _ = run_maven_dependency_tree(mvn_dir, args.maven_profiles)
    cves = load_cve_findings(mvn_dir, args.cve_report)
    dot_graph = build_dot_graph(modules, deps)

    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project_dir": str(mvn_dir),
        "summary": {
            "modules_count": len(modules),
            "direct_deps_count": len(deps),
            "managed_deps_count": len(mgmt_deps),
            "transitive_deps_count": len(transitive),
            "duplicates_count": len(duplicates),
            "conflicts_count": len(conflicts),
            "cve_count": len(cves),
        },
        "modules": modules,
        "dependencies": deps,
        "transitive_deps": transitive,
        "duplicates": duplicates,
        "conflicts": conflicts,
        "cves": cves,
        "dot_graph": dot_graph,
    }

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "dependencies-report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "dependencies-report.md").write_text(build_markdown(report), encoding="utf-8")
    (out_dir / "dependencies-report.html").write_text(build_html(report), encoding="utf-8")
    (out_dir / "dependencies.dot").write_text(dot_graph, encoding="utf-8")

    s = report["summary"]
    print(
        f"[OK] Rapport dependances genere dans {out_dir}/ : "
        f"{s['modules_count']} module(s), {s['direct_deps_count']} directe(s), "
        f"{s['transitive_deps_count']} transitive(s), {s['duplicates_count']} doublon(s), "
        f"{s['conflicts_count']} conflit(s), {s['cve_count']} CVE."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
