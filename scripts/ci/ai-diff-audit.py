#!/usr/bin/env python3
"""
Audit assiste par IA du delta de code (diff Git entre version precedente et version cible).
  - Mode IA (si AI_API_URL et/ou AI_API_KEY sont definis) :
      * AI_PROVIDER=openai_compat (defaut) : compatible OpenAI, Ollama, vLLM, LiteLLM, Azure-proxy
      * AI_PROVIDER=gemini                 : API REST Google Gemini (generativelanguage.googleapis.com)
  - Mode heuristique local (fallback automatique si aucune IA n'est configuree) :
      * Detecte les fichiers et motifs sensibles (SQL, auth, crypto, exec, deserialisation, config, deps)
      * Genere un prompt pret a l'emploi pour revue manuelle avec un LLM
  - Exporte ai-diff-audit.json, ai-diff-audit.md et ai-diff-audit.html
Sans dependance externe (Python 3.6+ standard library uniquement).
"""

import argparse
import html
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

RISK_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    ("SQL / Injection", "HIGH", re.compile(r"(executeQuery|executeUpdate|createNativeQuery|Statement\.execute|\bSELECT\b.+\+|\bDELETE\s+FROM\b|\bUPDATE\s+.+\bSET\b)", re.IGNORECASE)),
    ("Execution commande / Process", "CRITICAL", re.compile(r"(Runtime\.getRuntime|ProcessBuilder|os\.system|subprocess\.|eval\(|exec\()", re.IGNORECASE)),
    ("Authentification / Autorisation", "HIGH", re.compile(r"(PreAuthorize|Secured|RolesAllowed|PasswordEncoder|BCrypt|JWT|Authorization|SecurityConfig|ldap|oauth)", re.IGNORECASE)),
    ("Cryptographie / Secrets", "HIGH", re.compile(r"(password\s*=|secret\s*=|api[_-]?key\s*=|private[_-]?key|Cipher\.getInstance|MD5|SHA-1|SSLContext|TrustManager)", re.IGNORECASE)),
    ("Deserialisation / XXE", "CRITICAL", re.compile(r"(ObjectInputStream|readObject\(|XMLDecoder|DocumentBuilderFactory|SAXParser|XStream|SnakeYAML)", re.IGNORECASE)),
    ("Configuration / Dependances", "MEDIUM", re.compile(r"(pom\.xml|build\.gradle|package\.json|application\.properties|application\.yml|web\.xml|Dockerfile)", re.IGNORECASE)),
]

SENSITIVE_FILE_RE = re.compile(
    r"(pom\.xml|web\.xml|security|auth|login|password|crypto|cipher|sql|migration|config|\.env|dockerfile|\.gitlab-ci)",
    re.IGNORECASE,
)


def run_git(args: List[str], check: bool = False) -> str:
    res = subprocess.run(
        ["git", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def analyze_heuristics(files: List[dict], patch_text: str) -> dict:
    alerts: List[dict] = []
    seen: set = set()

    for f in files:
        fpath = f.get("path", "")
        if SENSITIVE_FILE_RE.search(fpath):
            key = ("file", fpath)
            if key not in seen:
                seen.add(key)
                alerts.append({
                    "category": "Fichier sensible",
                    "severity": "MEDIUM",
                    "location": fpath,
                    "detail": f"+{f.get('added', 0)}/-{f.get('deleted', 0)} ({f.get('status', 'MODIFIED')})",
                })

    current_file = ""
    for line in patch_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        added_line = line[1:]
        for cat, sev, pat in RISK_PATTERNS:
            if pat.search(added_line):
                snippet = re.sub(r"\s+", " ", added_line).strip()
                if len(snippet) > 140:
                    snippet = snippet[:137] + "..."
                key = (cat, current_file, snippet[:60])
                if key not in seen:
                    seen.add(key)
                    alerts.append({
                        "category": cat,
                        "severity": sev,
                        "location": current_file or "diff",
                        "detail": snippet,
                    })
                break

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    alerts.sort(key=lambda a: (sev_rank.get(a["severity"], 9), a["location"]))

    if any(a["severity"] == "CRITICAL" for a in alerts):
        risk_level = "CRITICAL"
    elif any(a["severity"] == "HIGH" for a in alerts):
        risk_level = "HIGH"
    elif alerts:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {"risk_level": risk_level, "alerts": alerts[:80]}


def build_ai_prompt(diff_meta: dict, patch_text: str, max_chars: int) -> str:
    summary = diff_meta.get("summary") or {}
    files = diff_meta.get("files") or []
    commits = diff_meta.get("commits") or []

    file_lines = [
        f"- [{f.get('status', 'M')}] {f.get('path', '')} (+{f.get('added', 0)}/-{f.get('deleted', 0)})"
        for f in files[:80]
    ]
    commit_lines = [
        f"- {c.get('sha', '')[:8]} ({c.get('date', '')}) {c.get('author', '')}: {c.get('subject', '')}"
        for c in commits[:40]
    ]

    truncated_patch = patch_text
    trunc_note = ""
    if len(patch_text) > max_chars:
        truncated_patch = patch_text[:max_chars]
        trunc_note = f"\n[NOTE: diff tronque a {max_chars} caracteres sur {len(patch_text)}]"

    return "\n".join([
        "Tu es un auditeur senior securite et qualite logicielle (Java/Web/DevSecOps).",
        "Analyse ce delta de code Git entre deux versions d'une livraison TMA et produis un rapport structure en francais (Markdown) comprenant :",
        "1. **Synthese executive** et **niveau de risque global** (FAIBLE / MOYEN / ELEVE / CRITIQUE).",
        "2. **Points de vigilance securite** (injections, auth/droits, secrets, deserialisation, crypto, XSS, etc.) avec fichiers concernes.",
        "3. **Risques de regression / qualite / performance**.",
        "4. **Changements de configuration ou de dependances** notables.",
        "5. **Recommandations de tests et checklist d'audit manuel**.",
        "",
        f"Base : {diff_meta.get('base_ref', 'N/A')} -> Cible : {diff_meta.get('target_ref', 'N/A')}",
        f"Statistiques : {summary.get('files_changed', len(files))} fichiers, +{summary.get('insertions', 0)} / -{summary.get('deletions', 0)} lignes",
        "",
        "Fichiers modifies :",
        "\n".join(file_lines) or "- (aucun)",
        "",
        "Commits :",
        "\n".join(commit_lines) or "- (aucun)",
        "",
        "Diff Git :",
        "```diff",
        truncated_patch,
        "```",
        trunc_note,
    ])


def call_openai_compat(
    api_url: str,
    api_key: str,
    model: str,
    prompt: str,
    insecure: bool,
    timeout: int,
) -> str:
    endpoint = api_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint = endpoint + "/chat/completions"

    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": "Tu es un auditeur securite et qualite logicielle experimente."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }).encode("utf-8")

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    ctx = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    choices = data.get("choices") or []
    if not choices:
        raise RuntimeError(f"Reponse API LLM vide : {data}")
    return str(choices[0].get("message", {}).get("content") or "").strip()


def call_gemini(
    api_url: str,
    api_key: str,
    model: str,
    prompt: str,
    insecure: bool,
    timeout: int,
) -> str:
    base = (api_url or "https://generativelanguage.googleapis.com").rstrip("/")
    endpoint = f"{base}/v1beta/models/{model}:generateContent?key={api_key}"
    payload = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2},
    }).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    ctx = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Reponse Gemini vide : {data}")
    parts = (candidates[0].get("content") or {}).get("parts") or []
    return "\n".join(str(p.get("text") or "") for p in parts).strip()


def build_markdown_report(result: dict) -> str:
    heur = result.get("heuristics") or {}
    alerts = heur.get("alerts") or []
    lines = [
        "# Audit du Delta de Code (assiste par IA)",
        "",
        f"- **Date** : {result['generated_at']}",
        f"- **Base -> Cible** : `{result.get('base_ref', 'N/A')}` -> `{result.get('target_ref', 'N/A')}`",
        f"- **Fichiers modifies** : {result.get('summary', {}).get('files_changed', 0)} (+{result.get('summary', {}).get('insertions', 0)} / -{result.get('summary', {}).get('deletions', 0)})",
        f"- **Mode** : `{result['mode']}` (fournisseur : `{result.get('provider') or 'aucun'}`, modele : `{result.get('model') or '-'}`)",
        f"- **Niveau de risque heuristique** : **{heur.get('risk_level', 'LOW')}**",
        "",
    ]
    if result.get("ai_error"):
        lines.extend([
            f"> **Note** : Appel IA impossible (`{result['ai_error']}`) — rapport base sur l'analyse heuristique locale.",
            "",
        ])

    if result.get("ai_analysis"):
        lines.extend([
            "## Analyse IA",
            "",
            result["ai_analysis"],
            "",
        ])

    lines.extend([
        f"## Alertes heuristiques locales ({len(alerts)})",
        "",
    ])
    if alerts:
        lines.append("| Severite | Categorie | Fichier | Extrait |")
        lines.append("|---|---|---|---|")
        for a in alerts:
            detail = a["detail"].replace("|", "\\|")
            lines.append(f"| {a['severity']} | {a['category']} | `{a['location']}` | `{detail}` |")
    else:
        lines.append("_Aucun motif sensible detecte automatiquement._")
    lines.append("")
    return "\n".join(lines)


def build_html_report(result: dict) -> str:
    heur = result.get("heuristics") or {}
    alerts = heur.get("alerts") or []
    risk = heur.get("risk_level", "LOW")
    risk_cls = {
        "CRITICAL": "sev-critical",
        "HIGH": "sev-major",
        "MEDIUM": "sev-minor",
        "LOW": "sev-ok",
    }.get(risk, "sev-ok")

    rows = []
    for a in alerts:
        sev = a["severity"]
        scls = {"CRITICAL": "sev-critical", "HIGH": "sev-major", "MEDIUM": "sev-minor"}.get(sev, "sev-ok")
        rows.append(
            f"<tr>"
            f"<td><span class='pill {scls}'>{html.escape(sev)}</span></td>"
            f"<td>{html.escape(a['category'])}</td>"
            f"<td><code>{html.escape(a['location'])}</code></td>"
            f"<td><code>{html.escape(a['detail'])}</code></td>"
            f"</tr>"
        )

    ai_block = ""
    if result.get("ai_analysis"):
        ai_block = (
            "<h2>Analyse IA</h2>"
            f"<pre class='ai-box'>{html.escape(result['ai_analysis'])}</pre>"
        )
    elif result.get("ai_error"):
        ai_block = (
            f"<p class='warn-box'>Appel IA impossible : {html.escape(result['ai_error'])}. "
            "Rapport genere avec l'analyse heuristique locale.</p>"
        )
    else:
        ai_block = (
            "<p class='info-box'>Aucune API IA configuree (<code>AI_API_URL</code> / <code>AI_API_KEY</code>). "
            "Analyse heuristique locale executee ; le prompt pret a l'emploi est disponible dans <code>ai-diff-audit.json</code>.</p>"
        )

    s = result.get("summary") or {}
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Audit Delta de Code (IA)</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
  .sub {{ color: #64748b; font-size: 13px; margin-bottom: 18px; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 16px; min-width: 140px; }}
  .card .label {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 600; }}
  .card .val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }}
  .sev-critical {{ background: #dc2626; }}
  .sev-major {{ background: #ea580c; }}
  .sev-minor {{ background: #ca8a04; }}
  .sev-ok {{ background: #16a34a; }}
  .ai-box {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; white-space: pre-wrap; font-family: inherit; font-size: 13px; line-height: 1.55; }}
  .info-box {{ background: #e0f2fe; color: #0369a1; border: 1px solid #bae6fd; border-radius: 8px; padding: 12px 14px; font-size: 13px; }}
  .warn-box {{ background: #fef3c7; color: #b45309; border: 1px solid #fde68a; border-radius: 8px; padding: 12px 14px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; margin-top: 10px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; font-size: 12.5px; vertical-align: top; }}
  th {{ background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }}
</style>
</head>
<body>
  <h1>Audit du Delta de Code (IA)</h1>
  <div class="sub">
    Base : <code>{html.escape(result.get('base_ref', 'N/A'))}</code> &rarr;
    Cible : <code>{html.escape(result.get('target_ref', 'N/A'))}</code> |
    Mode : <code>{html.escape(result['mode'])}</code> |
    Genere le {html.escape(result['generated_at'])}
  </div>
  <div class="cards">
    <div class="card"><div class="label">Risque heuristique</div><div class="val"><span class="pill {risk_cls}">{html.escape(risk)}</span></div></div>
    <div class="card"><div class="label">Fichiers modifies</div><div class="val">{s.get('files_changed', 0)}</div></div>
    <div class="card"><div class="label">Lignes +/-</div><div class="val">+{s.get('insertions', 0)} / -{s.get('deletions', 0)}</div></div>
    <div class="card"><div class="label">Alertes locales</div><div class="val">{len(alerts)}</div></div>
  </div>
  {ai_block}
  <h2>Alertes heuristiques locales ({len(alerts)})</h2>
  <table>
    <thead><tr><th>Severite</th><th>Categorie</th><th>Fichier</th><th>Extrait</th></tr></thead>
    <tbody>{''.join(rows) or '<tr><td colspan="4">Aucun motif sensible detecte.</td></tr>'}</tbody>
  </table>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit assiste par IA du delta de code Git.")
    parser.add_argument("--diff-report", default="reports/diff-report.json")
    parser.add_argument("--git-dir", default=".")
    parser.add_argument("--output-dir", default="reports")
    parser.add_argument("--provider", default=os.environ.get("AI_PROVIDER", "openai_compat"))
    parser.add_argument("--api-url", default=os.environ.get("AI_API_URL", ""))
    parser.add_argument("--api-key", default=os.environ.get("AI_API_KEY", ""))
    parser.add_argument("--model", default=os.environ.get("AI_MODEL", ""))
    parser.add_argument("--max-diff-chars", type=int, default=int(os.environ.get("AI_MAX_DIFF_CHARS", "30000")))
    parser.add_argument("--timeout", type=int, default=int(os.environ.get("AI_TIMEOUT", "120")))
    parser.add_argument("--insecure", action="store_true", help="Desactive la verification TLS")
    args = parser.parse_args()

    diff_path = Path(args.diff_report)
    if not diff_path.exists():
        print(f"[ERROR] Rapport diff introuvable : {diff_path}", file=sys.stderr)
        return 1

    diff_meta = json.loads(diff_path.read_text(encoding="utf-8"))
    base_sha = diff_meta.get("base_sha") or ""
    target_sha = diff_meta.get("target_sha") or ""
    patch_text = ""
    if base_sha and target_sha:
        patch_text = run_git(["-C", args.git_dir, "diff", base_sha, target_sha])

    heuristics = analyze_heuristics(diff_meta.get("files") or [], patch_text)
    prompt = build_ai_prompt(diff_meta, patch_text, args.max_diff_chars)

    mode = "heuristic_only"
    ai_analysis = ""
    ai_error = ""
    provider = (args.provider or "openai_compat").strip().lower()
    model = (args.model or "").strip()
    if not model:
        model = "gemini-2.0-flash" if provider == "gemini" else "gpt-4o-mini"

    can_call_ai = (provider == "gemini" and bool(args.api_key)) or (provider != "gemini" and bool(args.api_url))
    if can_call_ai:
        print(f"[INFO] Appel IA ({provider}, modele={model}) pour l'audit du delta...")
        try:
            if provider == "gemini":
                ai_analysis = call_gemini(args.api_url, args.api_key, model, prompt, args.insecure, args.timeout)
            else:
                ai_analysis = call_openai_compat(args.api_url, args.api_key, model, prompt, args.insecure, args.timeout)
            mode = "ai_assisted"
            print("[OK] Analyse IA terminee.")
        except Exception as exc:
            ai_error = str(exc)
            print(f"[WARN] Appel IA echoue ({ai_error}) — fallback heuristique local.", file=sys.stderr)
    else:
        print("[INFO] Aucune API IA configuree — generation de l'audit heuristique local + prompt pret a l'emploi.")

    result = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "provider": provider if can_call_ai else "",
        "model": model if can_call_ai else "",
        "base_ref": diff_meta.get("base_ref", ""),
        "target_ref": diff_meta.get("target_ref", ""),
        "summary": diff_meta.get("summary") or {},
        "heuristics": heuristics,
        "ai_analysis": ai_analysis,
        "ai_error": ai_error,
        "prompt": prompt if not ai_analysis else "",
    }

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "ai-diff-audit.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "ai-diff-audit.md").write_text(build_markdown_report(result), encoding="utf-8")
    (out_dir / "ai-diff-audit.html").write_text(build_html_report(result), encoding="utf-8")

    print(
        f"[OK] Audit delta genere dans {out_dir}/ "
        f"(mode={mode}, risque={heuristics['risk_level']}, {len(heuristics['alerts'])} alerte(s))."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
