#!/usr/bin/env bash
# ==============================================================================
# dumpze.sh — Liste et telecharge les livrables .zip depuis la zone d'echange SFTP.
# Aucun mot de passe en clair dans ce script : la configuration est lue depuis
# config/ze.env (non versionne) ou depuis les variables d'environnement ZE_SFTP_*.
#
# Usage :
#   ./dumpze.sh                  # Liste les .zip correspondant a ZE_LIST_PATTERN
#   ./dumpze.sh <chemin_distant> # Telecharge le .zip dans le repertoire courant
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ZE_CONFIG_FILE="${ZE_CONFIG_FILE:-${ROOT_DIR}/config/ze.env}"

# Charge la configuration locale si presente (sans ecraser les variables deja fournies)
if [[ -f "$ZE_CONFIG_FILE" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
        if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
            key="${BASH_REMATCH[1]}"
            val="${BASH_REMATCH[2]}"
            # Retire d'eventuels guillemets simples ou doubles englobants
            val="${val#\"}" ; val="${val%\"}"
            val="${val#\'}" ; val="${val%\'}"
            if [[ -z "${!key+x}" || -z "${!key}" ]]; then
                export "${key}=${val}"
            fi
        fi
    done < "$ZE_CONFIG_FILE"
fi

ZE_SFTP_HOST="${ZE_SFTP_HOST:-}"
ZE_SFTP_PORT="${ZE_SFTP_PORT:-822}"
ZE_SFTP_USER="${ZE_SFTP_USER:-}"
ZE_SFTP_PASSWORD="${ZE_SFTP_PASSWORD:-}"
ZE_SFTP_PASSWORD_FILE="${ZE_SFTP_PASSWORD_FILE:-}"
ZE_SSH_KEY_PATH="${ZE_SSH_KEY_PATH:-}"
ZE_LIST_PATTERN="${ZE_LIST_PATTERN:-/TMA/*/*/LIVRAISONS/*_dump/*.zip}"
if [[ -z "${ZE_SFTP_EXTRA_OPTS+x}" ]]; then
    if ssh -G -o "RSAMinSize=1024" localhost >/dev/null 2>&1; then
        ZE_SFTP_EXTRA_OPTS="RSAMinSize=1024"
    else
        ZE_SFTP_EXTRA_OPTS=""
    fi
fi

if [[ -z "$ZE_SFTP_PASSWORD" && -n "$ZE_SFTP_PASSWORD_FILE" && -f "$ZE_SFTP_PASSWORD_FILE" ]]; then
    ZE_SFTP_PASSWORD="$(tr -d '\r\n' < "$ZE_SFTP_PASSWORD_FILE")"
fi

if [[ -z "$ZE_SFTP_HOST" || -z "$ZE_SFTP_USER" ]]; then
    echo "Erreur : ZE_SFTP_HOST et ZE_SFTP_USER doivent etre definis dans ${ZE_CONFIG_FILE} ou dans l'environnement." >&2
    exit 1
fi

SFTP_ARGS=(
    -o "Port=${ZE_SFTP_PORT}"
    -o "StrictHostKeyChecking=no"
)
if [[ -n "$ZE_SFTP_EXTRA_OPTS" ]]; then
    if ssh -G -o "$ZE_SFTP_EXTRA_OPTS" localhost >/dev/null 2>&1; then
        SFTP_ARGS+=(-o "$ZE_SFTP_EXTRA_OPTS")
    fi
fi

run_sftp() {
    if [[ -n "$ZE_SSH_KEY_PATH" ]]; then
        sftp -i "$ZE_SSH_KEY_PATH" -o "BatchMode=yes" "${SFTP_ARGS[@]}" "${ZE_SFTP_USER}@${ZE_SFTP_HOST}"
    elif [[ -n "$ZE_SFTP_PASSWORD" ]]; then
        if command -v sshpass >/dev/null 2>&1; then
            # Utilisation de sshpass -e (via variable SSHPASS) pour ne pas exposer le mot de passe dans 'ps'
            SSHPASS="$ZE_SFTP_PASSWORD" sshpass -e sftp "${SFTP_ARGS[@]}" "${ZE_SFTP_USER}@${ZE_SFTP_HOST}"
        else
            # Fallback 100 % Bash via SSH_ASKPASS + setsid (fonctionne sur RHEL 7 sans sshpass / expect / python)
            local askpass_script rc=0
            askpass_script="$(mktemp /tmp/ze_askpass_XXXXXX.sh)"
            chmod 700 "$askpass_script"
            cat <<'EOF' > "$askpass_script"
#!/usr/bin/env bash
printf '%s\n' "$ZE_SFTP_PASSWORD"
EOF
            set +e
            ZE_SFTP_PASSWORD="$ZE_SFTP_PASSWORD" \
            DISPLAY="${DISPLAY:-:0}" \
            SSH_ASKPASS="$askpass_script" \
            SSH_ASKPASS_REQUIRE="force" \
            setsid sftp \
                -o "PreferredAuthentications=password,keyboard-interactive" \
                -o "PubkeyAuthentication=no" \
                "${SFTP_ARGS[@]}" "${ZE_SFTP_USER}@${ZE_SFTP_HOST}"
            rc=$?
            set -e
            rm -f "$askpass_script"
            return "$rc"
        fi
    else
        sftp "${SFTP_ARGS[@]}" "${ZE_SFTP_USER}@${ZE_SFTP_HOST}"
    fi
}

if [[ $# -eq 0 ]]; then
    echo "#####"
    echo "Veuillez utiliser la commande :"
    echo "dumpze.sh <chemin du dump>"
    echo "Pour telecharger le dump"
    echo ""
    echo "#####LISTE DES DUMPS :: "
    err_file="$(mktemp)"
    trap 'rm -f "$err_file"' EXIT
    set +e
    printf 'ls %s\n' "$ZE_LIST_PATTERN" | run_sftp 2>"$err_file"
    rc=$?
    set -e
    if [[ $rc -ne 0 ]]; then
        cat "$err_file" >&2
        exit "$rc"
    fi
else
    echo "RECUPERATION DU DUMP EN COURS ..."
    printf 'get "%s" .\n' "$1" | run_sftp
fi
