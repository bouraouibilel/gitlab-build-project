#!/usr/bin/env bash
# ==============================================================================
# import-tma-zip.sh
# Execute sur le serveur distant (via SSH ou via cron Linux).
# Decompresse une archive .zip livree par la TMA contenant un ou plusieurs
# depots Git (branches + tags) et pousse les mises a jour vers GitLab,
# independamment du nom de l'application.
#
# Resolution de l'URL GitLab cible (par ordre de priorite) :
#   1. Variable GITLAB_SINGLE_REPO_URL (force une URL exacte)
#   2. Fichier REPO_MAP_FILE (lignes au format : nom_repo=git@host:groupe/repo.git)
#   3. Mode GITLAB_URL_MODE :
#      - "nested" : ${GITLAB_BASE_URL}/${repo_name}/${repo_name}.git (ex: applis/<app>/<app>.git)
#      - "flat"   : ${GITLAB_BASE_URL}/${repo_name}.git (ex: applis/<app>.git)
#      - "origin" : conserve le remote origin du depot (avec reecriture optionnelle d'hote)
# ==============================================================================

set -euo pipefail

# --- Configuration (surchargeable via variables d'environnement ou fichier .env) ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${ENV_FILE:-${SCRIPT_DIR}/import-tma.env}"
if [[ -f "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$ENV_FILE"
fi

GITLAB_BASE_URL="${GITLAB_BASE_URL:-git@gitlab.exemple.local:applis}"
GITLAB_URL_MODE="${GITLAB_URL_MODE:-flat}"
GITLAB_SINGLE_REPO_URL="${GITLAB_SINGLE_REPO_URL:-}"
REPO_MAP_FILE="${REPO_MAP_FILE:-/opt/gitdata/tma-import/repos.conf}"

INCOMING_DIR="${INCOMING_DIR:-/opt/gitdata/tma-import/incoming}"
ARCHIVE_DIR="${ARCHIVE_DIR:-/opt/gitdata/tma-import/archived}"
FAILED_DIR="${FAILED_DIR:-/opt/gitdata/tma-import/failed}"
WORK_ROOT="${WORK_ROOT:-/opt/gitdata/tma-import/work}"
LOG_FILE="${LOG_FILE:-/opt/gitdata/tma-import/import.log}"

# Optionnel : forcer le push en cas de reecriture d'historique TMA (deconseille par defaut)
ALLOW_FORCE_PUSH="${ALLOW_FORCE_PUSH:-false}"

mkdir -p "$INCOMING_DIR" "$ARCHIVE_DIR" "$FAILED_DIR" "$WORK_ROOT"

log() {
    local level="$1"
    shift
    printf '[%s] [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$*" | tee -a "$LOG_FILE"
}

lookup_repo_map() {
    local key="$1"
    if [[ ! -f "$REPO_MAP_FILE" ]]; then
        return 1
    fi
    awk -F'=' -v k="$key" '
        /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
        {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1)
            if ($1 == k) {
                sub(/^[^=]+=/, "", $0)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
                print $0
                exit 0
            }
        }
    ' "$REPO_MAP_FILE"
}

resolve_target_url() {
    local repo_dir="$1"
    local repo_name="$2"
    local base_url="${GITLAB_BASE_URL%/}"

    if [[ -n "$GITLAB_SINGLE_REPO_URL" ]]; then
        echo "$GITLAB_SINGLE_REPO_URL"
        return 0
    fi

    local mapped_url=""
    mapped_url="$(lookup_repo_map "$repo_name" || true)"
    if [[ -n "$mapped_url" ]]; then
        echo "$mapped_url"
        return 0
    fi

    case "$GITLAB_URL_MODE" in
        nested)
            echo "${base_url}/${repo_name}/${repo_name}.git"
            ;;
        origin)
            local origin_url
            origin_url="$(git -C "$repo_dir" remote get-url origin 2>/dev/null || true)"
            if [[ -z "$origin_url" ]]; then
                log ERROR "GITLAB_URL_MODE=origin mais aucun remote 'origin' dans $repo_dir"
                return 1
            fi
            echo "$origin_url"
            ;;
        flat|*)
            echo "${base_url}/${repo_name}.git"
            ;;
    esac
}

push_git_repo() {
    local repo_dir="$1"
    local fallback_name="$2"
    local repo_name
    repo_name="$(basename "$repo_dir")"
    if [[ "$repo_dir" == "$EXTRACT_ROOT" ]]; then
        repo_name="$fallback_name"
    fi
    # Retirer le suffixe .git pour les depots bare (ex: app1.git -> app1)
    repo_name="${repo_name%.git}"

    local target_url
    target_url="$(resolve_target_url "$repo_dir" "$repo_name")"

    local repo_type="standard"
    if [[ ! -d "${repo_dir}/.git" && -f "${repo_dir}/HEAD" ]]; then
        repo_type="bare"
    fi
    log INFO "Depot Git (${repo_type}) detecte : $repo_dir (nom=$repo_name) -> $target_url"

    pushd "$repo_dir" >/dev/null

    local branch_count tag_count
    branch_count="$(git for-each-ref --format='%(refname)' refs/heads 2>/dev/null | wc -l | tr -d ' ')"
    tag_count="$(git for-each-ref --format='%(refname)' refs/tags 2>/dev/null | wc -l | tr -d ' ')"
    log INFO "Contenu du depot $repo_name : ${branch_count} branche(s), ${tag_count} tag(s)."

    # Nettoyage / ajout du remote cible GitLab
    if git remote get-url gitlab-target >/dev/null 2>&1; then
        git remote set-url gitlab-target "$target_url"
    else
        git remote add gitlab-target "$target_url"
    fi

    local push_flags=()
    if [[ "$ALLOW_FORCE_PUSH" == "true" ]]; then
        push_flags+=(--force)
    fi

    # Push de toutes les branches locales presentes dans le depot TMA
    log INFO "Push des branches vers $target_url ..."
    git push ${push_flags[@]+"${push_flags[@]}"} gitlab-target --all

    # Push de tous les tags presents dans le depot TMA
    log INFO "Push des tags vers $target_url ..."
    git push ${push_flags[@]+"${push_flags[@]}"} gitlab-target --tags

    popd >/dev/null
    log INFO "Push termine pour $repo_name."
}

discover_git_repos() {
    local search_root="$1"
    local -A seen_roots=()

    # 1. Depots standards (repertoire contenant un sous-repertoire .git)
    while IFS= read -r git_dir; do
        [[ -z "$git_dir" ]] && continue
        local root
        root="$(dirname "$git_dir")"
        if [[ -z "${seen_roots[$root]+x}" ]]; then
            seen_roots["$root"]=1
            printf '%s\n' "$root"
        fi
    done < <(find "$search_root" -type d -name ".git" | sort)

    # 2. Depots bare (repertoire contenant HEAD + objects/ + refs/, hors dossiers .git)
    while IFS= read -r head_file; do
        [[ -z "$head_file" ]] && continue
        local candidate
        candidate="$(dirname "$head_file")"
        if [[ "$(basename "$candidate")" == ".git" || "$candidate" == *"/.git/"* ]]; then
            continue
        fi
        if [[ -d "${candidate}/objects" && -d "${candidate}/refs" ]]; then
            if [[ -z "${seen_roots[$candidate]+x}" ]]; then
                seen_roots["$candidate"]=1
                printf '%s\n' "$candidate"
            fi
        fi
    done < <(find "$search_root" -type f -name "HEAD" | sort)
}

extract_nested_archives() {
    local search_root="$1"
    local extracted=0
    local idx=0

    while IFS= read -r nested; do
        [[ -z "$nested" ]] && continue
        idx=$((idx + 1))
        local dest="${search_root}/_nested_${idx}"
        mkdir -p "$dest"
        log INFO "Decompression de l'archive imbriquee : $(basename "$nested") ..."
        case "$nested" in
            *.zip)
                unzip -q "$nested" -d "$dest" && extracted=1 || log WARN "Echec unzip sur $nested"
                ;;
            *.tar.gz|*.tgz)
                tar -xzf "$nested" -C "$dest" && extracted=1 || log WARN "Echec tar -xzf sur $nested"
                ;;
            *.tar)
                tar -xf "$nested" -C "$dest" && extracted=1 || log WARN "Echec tar -xf sur $nested"
                ;;
        esac
    done < <(find "$search_root" -maxdepth 3 -type f \( -name "*.zip" -o -name "*.tar.gz" -o -name "*.tgz" -o -name "*.tar" \) | sort)

    return $(( extracted == 1 ? 0 : 1 ))
}

process_zip() {
    local zip_path="$1"
    local zip_name
    zip_name="$(basename "$zip_path")"
    local zip_stem="${zip_name%.zip}"

    if [[ ! -f "$zip_path" ]]; then
        log ERROR "Archive introuvable : $zip_path"
        return 1
    fi

    local run_id
    run_id="$(date '+%Y%m%d_%H%M%S')_${zip_stem}"
    EXTRACT_ROOT="${WORK_ROOT}/${run_id}"
    mkdir -p "$EXTRACT_ROOT"

    log INFO "Decompression de $zip_path dans $EXTRACT_ROOT ..."
    if ! unzip -q "$zip_path" -d "$EXTRACT_ROOT"; then
        log ERROR "Echec de la decompression de $zip_name"
        mv "$zip_path" "${FAILED_DIR}/${run_id}.zip"
        rm -rf "$EXTRACT_ROOT"
        return 1
    fi

    # Recherche des depots Git (standards .git ET depots bare)
    mapfile -t repo_roots < <(discover_git_repos "$EXTRACT_ROOT")

    # Si aucun depot trouve directement, tenter de decompresser d'eventuelles archives imbriquees
    if [[ ${#repo_roots[@]} -eq 0 ]]; then
        if extract_nested_archives "$EXTRACT_ROOT"; then
            mapfile -t repo_roots < <(discover_git_repos "$EXTRACT_ROOT")
        fi
    fi

    if [[ ${#repo_roots[@]} -eq 0 ]]; then
        log ERROR "Aucun depot Git (standard ou bare) trouve dans $zip_name"
        log INFO "Apercu du contenu extrait (profondeur 3) :"
        find "$EXTRACT_ROOT" -maxdepth 3 | head -n 30 | while IFS= read -r entry; do
            log INFO "  - ${entry#$EXTRACT_ROOT/}"
        done || true
        mv "$zip_path" "${FAILED_DIR}/${run_id}.zip"
        rm -rf "$EXTRACT_ROOT"
        return 1
    fi

    log INFO "${#repo_roots[@]} depot(s) Git trouve(s) dans $zip_name."

    local has_error=0
    for repo_root in "${repo_roots[@]}"; do
        if ! push_git_repo "$repo_root" "$zip_stem"; then
            log ERROR "Echec du push pour $repo_root"
            has_error=1
        fi
    done

    # Nettoyage du repertoire temporaire
    rm -rf "$EXTRACT_ROOT"

    if [[ $has_error -eq 0 ]]; then
        mv "$zip_path" "${ARCHIVE_DIR}/${run_id}.zip"
        log INFO "Archive $zip_name traitee et deplacee vers $ARCHIVE_DIR."
        return 0
    else
        mv "$zip_path" "${FAILED_DIR}/${run_id}.zip"
        log ERROR "Archive $zip_name en erreur, deplacee vers $FAILED_DIR."
        return 1
    fi
}

# --- Point d'entree ---
# Mode 1 : appele avec un chemin de fichier .zip en argument (depuis SSH / Git Bash)
# Mode 2 : appele sans argument (ex: cron Linux) -> traite tous les .zip de INCOMING_DIR
if [[ $# -ge 1 ]]; then
    process_zip "$1"
else
    shopt -s nullglob
    zips=("$INCOMING_DIR"/*.zip)
    if [[ ${#zips[@]} -eq 0 ]]; then
        exit 0
    fi
    for z in "${zips[@]}"; do
        process_zip "$z"
    done
fi
