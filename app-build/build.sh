#!/bin/bash
# ==============================================================================
# build.sh — Script generique de build / JaCoCo / SonarQube (Java / Maven)
# Independant du nom de l'application : pilote par variables d'environnement
# (fournies par GitLab CI ou surchargeables manuellement) + auto-detection pom.xml.
#
# Usage : ./build.sh [version] [build|jacoco|sonar] [cible(optionnel: 899|995)]
# ==============================================================================

set -euo pipefail

# --- Arguments ---
TAG_VERSION="${1:-}"
ACTION="${2:-}"
CIBLE="${3:-${SONAR_VERSION:-899}}" # '899' ou '995', par defaut '899'

if [ -z "$TAG_VERSION" ] || [ -z "$ACTION" ]; then
    echo "Erreur : Parametres manquants."
    echo "Usage: ./build.sh [version] [build|jacoco|sonar] [cible(optionnel)]"
    echo "Exemple: ./build.sh 20271.1.0 build 995"
    exit 1
fi

# --- Resolution generique de l'application et du depot ---
GIT_REPO_URL="${GIT_REPO_URL:-}"
if [ -z "$GIT_REPO_URL" ] && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    GIT_REPO_URL="$(git config --get remote.origin.url || true)"
fi

APP_NAME="${APP_NAME:-${CI_PROJECT_NAME:-}}"
if [ -z "$APP_NAME" ] && [ -n "$GIT_REPO_URL" ]; then
    APP_NAME="$(basename "$GIT_REPO_URL" .git)"
fi
if [ -z "$APP_NAME" ]; then
    echo "Erreur : Impossible de determiner le nom de l'application (definissez APP_NAME ou GIT_REPO_URL)."
    exit 1
fi

projectName="${SONAR_PROJECT_NAME:-$APP_NAME}"
BUILD_WORK_ROOT="${BUILD_WORK_ROOT:-/opt/gitdata/tma-synch}"
PROJET_BASE_PATH="${BUILD_WORK_DIR:-${BUILD_WORK_ROOT}/${APP_NAME}}"
SAFE_TAG_VERSION="$(printf '%s' "$TAG_VERSION" | tr '/ ' '__')"
CLONE_REF="${GIT_REF:-$TAG_VERSION}"
PROJET_DIR="${APP_NAME}-${SAFE_TAG_VERSION}"
PROJET_GIT_PATH="${PROJET_BASE_PATH}/${PROJET_DIR}"
JAVA_TMP_DIR="${JAVA_TMP_DIR:-/opt/gitdata/java_tmp}"
KEEP_RECENT_BUILDS="${KEEP_RECENT_BUILDS:-5}"

# Profils Maven optionnels (ex: MAVEN_PROFILES="profil1,profil2")
MAVEN_PROFILES="${MAVEN_PROFILES:-}"
# Option -DskipTests=true pour ignorer l'execution des tests lors du build
SKIP_TESTS="${SKIP_TESTS:-false}"
# Sous-repertoire optionnel du pom.xml parent (ex: "mon-appli-parent" ou "backend/parent")
POM_SUBDIR="${POM_SUBDIR:-}"

resolve_mvn_dir() {
    local sub="${POM_SUBDIR#/}"
    sub="${sub%/}"
    if [ -n "$sub" ]; then
        PROJET_MVN_DIR="${PROJET_GIT_PATH}/${sub}"
    else
        PROJET_MVN_DIR="${PROJET_GIT_PATH}"
    fi
    if [ ! -d "$PROJET_MVN_DIR" ]; then
        echo "Erreur : Sous-repertoire POM parent introuvable : $PROJET_MVN_DIR"
        exit 1
    fi
}

# --- Resolution generique du serveur SonarQube selon CIBLE (ex: sonar-1, sonar_prod) ---
CIBLE_KEY="$(echo "$CIBLE" | tr '[:lower:]-' '[:upper:]_')"
CIBLE_DIGITS="$(printf '%s' "$CIBLE" | sed -n 's/^.*[^0-9]\([0-9][0-9]*\)$/\1/p')"
HOST_VAR="SONAR_HOST_URL_${CIBLE_KEY}"
TOKEN_VAR="SONAR_TOKEN_${CIBLE_KEY}"

sHost="${SONAR_HOST_URL:-${!HOST_VAR:-}}"
login="${SONAR_TOKEN:-${!TOKEN_VAR:-}}"
if [ -z "$sHost" ] && [ -n "$CIBLE_DIGITS" ]; then
    HOST_DIGITS_VAR="SONAR_HOST_URL_${CIBLE_DIGITS}"
    sHost="${!HOST_DIGITS_VAR:-}"
fi
if [ -z "$login" ] && [ -n "$CIBLE_DIGITS" ]; then
    TOKEN_DIGITS_VAR="SONAR_TOKEN_${CIBLE_DIGITS}"
    login="${!TOKEN_DIGITS_VAR:-}"
fi

log_step() {
    printf '[%s] [BUILD] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

echo "----------------------------------------------------"
echo "Application : $APP_NAME | Version : $TAG_VERSION | Action : $ACTION | Cible Sonar : $CIBLE ($sHost)"
echo "Repertoire  : $PROJET_GIT_PATH"
if [ -n "${BUILD_MVN_ALIAS:-}" ] || [ -n "${BUILD_JAVA_HOME:-}" ] || [ -n "${BUILD_MVN_BIN:-}" ]; then
    echo "Toolchain   : alias=${BUILD_MVN_ALIAS:-defaut} | JAVA_HOME=${BUILD_JAVA_HOME:-auto} | MVN=${BUILD_MVN_BIN:-auto}"
fi
echo "----------------------------------------------------"

mkdir -p "$PROJET_BASE_PATH"
cd "$PROJET_BASE_PATH"

# Verrou par application + version pour eviter les collisions de builds paralleles
LOCK_FILE="${PROJET_BASE_PATH}/.${APP_NAME}-${SAFE_TAG_VERSION}.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE"
    flock -w 300 9 || { echo "Erreur : Timeout attente verrou $LOCK_FILE"; exit 1; }
fi

cleanup_old_builds() {
    local keep="${KEEP_RECENT_BUILDS}"
    if ! [[ "$keep" =~ ^[0-9]+$ ]] || [ "$keep" -le 0 ]; then
        return 0
    fi
    # Purge les anciens dossiers de build au-dela de KEEP_RECENT_BUILDS
    local old_dirs
    old_dirs="$(ls -1dt "${PROJET_BASE_PATH}/${APP_NAME}-"* 2>/dev/null | tail -n +"$((keep + 1))" || true)"
    if [ -n "$old_dirs" ]; then
        echo "$old_dirs" | xargs -r rm -rf
    fi
    # Purge les anciens logs Maven au-dela de keep * 3
    local old_logs
    old_logs="$(ls -1t "${PROJET_BASE_PATH}/maven_"*.log 2>/dev/null | tail -n +"$((keep * 3 + 1))" || true)"
    if [ -n "$old_logs" ]; then
        echo "$old_logs" | xargs -r rm -f
    fi
}

# --- Fonctions d'execution Maven (supporte alias Java/Maven personnalise + fallback defaut) ---
mvn_m1_2() {
    local java_home="${JDK11_HOME:-/opt/java/jdk-11.0.12}"
    local mvn_bin="${MVN33_BIN:-/opt/maven/apache-maven-3.3.9/bin/mvn}"
    if [ -x "$mvn_bin" ] && [ -d "$java_home" ]; then
        JAVA_HOME="$java_home" "$mvn_bin" "$@"
    else
        mvn "$@"
    fi
}

mvn_m3_1() {
    local java_home="${JDK17_HOME:-/opt/java/jdk-17.0.17}"
    local mvn_bin="${MVN39_BIN:-/opt/maven/apache-maven-3.9.11/bin/mvn}"
    if [ -x "$mvn_bin" ] && [ -d "$java_home" ]; then
        JAVA_HOME="$java_home" "$mvn_bin" "$@"
    else
        mvn "$@"
    fi
}

resolve_shell_alias() {
    local alias_name="$1"
    local line=""
    local f
    for f in "${HOME}/.bashrc" "${HOME}/.bash_profile" "${HOME}/.profile" /etc/profile.d/*.sh; do
        [ -f "$f" ] || continue
        line="$(grep -E "^[[:space:]]*alias[[:space:]]+${alias_name}=" "$f" 2>/dev/null | tail -n 1 || true)"
        if [ -n "$line" ]; then
            # Extrait le contenu entre quotes apres alias name=
            line="${line#*=}"
            line="${line#\'}"
            line="${line%\'}"
            line="${line#\"}"
            line="${line%\"}"
            printf '%s' "$line"
            return 0
        fi
    done
    return 1
}

run_mvn_build() {
    local alias_name="${BUILD_MVN_ALIAS:-}"
    local java_home="${BUILD_JAVA_HOME:-}"
    local mvn_bin="${BUILD_MVN_BIN:-}"

    # Si seul le nom d'alias est fourni, tenter de le resoudre depuis ~/.bashrc ou ~/.bash_profile
    if [ -n "$alias_name" ] && [ -z "$java_home" ] && [ -z "$mvn_bin" ]; then
        local resolved_cmd=""
        resolved_cmd="$(resolve_shell_alias "$alias_name" || true)"
        if [ -n "$resolved_cmd" ]; then
            log_step "Alias shell '${alias_name}' resolu : ${resolved_cmd}"
            local token
            for token in $resolved_cmd; do
                case "$token" in
                    JAVA_HOME=*) java_home="${token#JAVA_HOME=}" ;;
                    *mvn) mvn_bin="$token" ;;
                esac
            done
        else
            log_step "Info : alias '${alias_name}' introuvable dans ~/.bashrc — utilisation de la toolchain par defaut."
        fi
    fi

    if [ -n "$java_home" ] || [ -n "$mvn_bin" ]; then
        local eff_mvn="${mvn_bin:-mvn}"
        if [ -n "$mvn_bin" ] && [ ! -x "$mvn_bin" ]; then
            echo "Erreur : binaire Maven introuvable ou non executable pour l'alias '${alias_name}' : $mvn_bin" >&2
            exit 1
        fi
        if [ -n "$java_home" ] && [ ! -d "$java_home" ]; then
            echo "Erreur : repertoire JAVA_HOME introuvable pour l'alias '${alias_name}' : $java_home" >&2
            exit 1
        fi
        log_step "Execution Maven avec alias '${alias_name:-custom}' (JAVA_HOME=${java_home:-defaut}, MVN=${eff_mvn})"
        if [ -n "$java_home" ]; then
            JAVA_HOME="$java_home" PATH="${java_home}/bin:${PATH}" "$eff_mvn" "$@"
        else
            "$eff_mvn" "$@"
        fi
        return $?
    fi

    mvn_m1_2 "$@"
}

# Charge une configuration locale optionnelle du projet (.ci-app.env) si presente
load_app_env() {
    if [ -f "${PROJET_GIT_PATH}/.ci-app.env" ]; then
        # shellcheck disable=SC1091
        source "${PROJET_GIT_PATH}/.ci-app.env"
        MAVEN_PROFILES="${MAVEN_PROFILES:-}"
        POM_SUBDIR="${POM_SUBDIR:-}"
        projectName="${SONAR_PROJECT_NAME:-$projectName}"
    fi
    resolve_mvn_dir
}

# Auto-detecte groupId:artifactId depuis le pom.xml parent si SONAR_PROJECT_KEY est vide
resolve_sonar_project_key() {
    if [ -n "${SONAR_PROJECT_KEY:-}" ]; then
        echo "$SONAR_PROJECT_KEY"
        return 0
    fi
    local pom_file="${PROJET_MVN_DIR}/pom.xml"
    if [ ! -f "$pom_file" ]; then
        pom_file="${PROJET_GIT_PATH}/pom.xml"
    fi
    if [ -f "$pom_file" ] && command -v python3 >/dev/null 2>&1; then
        python3 - "$pom_file" <<'PYEOF'
import sys, xml.etree.ElementTree as ET
tree = ET.parse(sys.argv[1])
root = tree.getroot()
def tag(el, name):
    for child in el:
        if child.tag.split('}')[-1] == name:
            return (child.text or '').strip()
    return ''
gid = tag(root, 'groupId')
if not gid:
    for child in root:
        if child.tag.split('}')[-1] == 'parent':
            gid = tag(child, 'groupId')
            break
aid = tag(root, 'artifactId')
if gid and aid:
    print(f"{gid}:{aid}")
PYEOF
        return 0
    fi
    echo "${CI_PROJECT_PATH_SLUG:-$APP_NAME}"
}

set_profile_args() {
    PROFILE_ARGS=()
    if [ -n "$MAVEN_PROFILES" ]; then
        PROFILE_ARGS=(-P "$MAVEN_PROFILES")
    fi
}

handle_failure() {
    local log_file="$1"
    echo "----------------------------------------------------"
    echo "ERREUR : L'etape '$ACTION' a echoue pour $APP_NAME ($TAG_VERSION) !"
    if [ -n "$log_file" ] && [ -f "$log_file" ]; then
        echo "Dernieres lignes du fichier de log ($log_file) :"
        echo "----------------------------------------------------"
        tail -n 30 "$log_file"
    fi
    echo "----------------------------------------------------"
    exit 1
}

# --- Traitement selon l'action ---
case "$ACTION" in
  "build")
    log_step "[1/4] Demarrage du build pour $APP_NAME (version=$TAG_VERSION)..."

    if [ -z "$GIT_REPO_URL" ]; then
        echo "Erreur : GIT_REPO_URL non defini pour le clonage."
        exit 1
    fi

    cd "$PROJET_BASE_PATH"
    cleanup_old_builds
    rm -rf "$PROJET_DIR"

    log_step "[2/4] Clonage du depot Git sur la ref/branche cible '${CLONE_REF}' : $GIT_REPO_URL -> $PROJET_BASE_PATH/$PROJET_DIR ..."
    if git clone --branch "$CLONE_REF" --single-branch "$GIT_REPO_URL" "$PROJET_DIR" 2>/dev/null; then
        cd "$PROJET_DIR"
        log_step "[3/4] Clone direct sur la ref/branche '${CLONE_REF}' reussi ($(git rev-parse --short HEAD))."
    elif git clone --branch "v${CLONE_REF}" --single-branch "$GIT_REPO_URL" "$PROJET_DIR" 2>/dev/null; then
        cd "$PROJET_DIR"
        log_step "[3/4] Clone direct sur le tag 'v${CLONE_REF}' reussi ($(git rev-parse --short HEAD))."
    else
        log_step "[2/4] Clone direct non applicable, clonage complet puis checkout de '${CLONE_REF}'..."
        git clone "$GIT_REPO_URL" "$PROJET_DIR" || handle_failure ""
        cd "$PROJET_DIR"
        log_step "[3/4] Checkout de la ref/branche ${CLONE_REF}..."
        git checkout -f "$CLONE_REF" || git checkout -f "origin/${CLONE_REF}" || git checkout -f "v${CLONE_REF}" || handle_failure ""
    fi
    CURRENT_DESC="$(git describe --tags --exact-match 2>/dev/null || git rev-parse --short HEAD)"
    log_step "Version checkoutee active : ${CURRENT_DESC} (dossier : ${PROJET_BASE_PATH}/${PROJET_DIR})"

    load_app_env
    set_profile_args
    cd "$PROJET_MVN_DIR"

    LOG_FILE="$PROJET_BASE_PATH/maven_compile_${SAFE_TAG_VERSION}.log"
    TEST_ARGS=(-DfailIfNoTests=false -Dmaven.test.failure.ignore=true)
    if [ "${SKIP_TESTS}" = "true" ]; then
        TEST_ARGS=(-DskipTests=true)
    fi
    log_step "[4/4] Compilation Maven dans ${PROJET_MVN_DIR} (profils='${MAVEN_PROFILES}', skipTests=${SKIP_TESTS}, log=$LOG_FILE)..."

    run_mvn_build -Dfile.encoding=UTF-8 \
      -e -U \
      clean install \
      "${TEST_ARGS[@]}" \
      -Dproject.reporting.outputEncoding=UTF-8 \
      -Dsonar.projectName="$projectName" \
      ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} \
      -Djava.io.tmpdir="$JAVA_TMP_DIR" \
      > "$LOG_FILE" 2>&1 || handle_failure "$LOG_FILE"
    log_step "Compilation Maven terminee avec succes."
    ;;

  "jacoco")
    log_step "[1/2] Preparation tests & JaCoCo pour $APP_NAME ($TAG_VERSION)..."

    if [ ! -d "$PROJET_GIT_PATH" ]; then
        echo "Dossier du projet introuvable : $PROJET_GIT_PATH. Veuillez lancer le 'build' en premier."
        exit 1
    fi

    cd "$PROJET_GIT_PATH"
    load_app_env
    set_profile_args
    cd "$PROJET_MVN_DIR"

    LOG_FILE="$PROJET_BASE_PATH/maven_test_jacoco_${SAFE_TAG_VERSION}.log"
    JACOCO_TEST_ARGS=(-Dmaven.test.failure.ignore=true)
    if [ "${SKIP_TESTS}" = "true" ]; then
        JACOCO_TEST_ARGS=(-DskipTests=true)
    fi
    log_step "[2/2] Execution tests & rapport JaCoCo dans ${PROJET_MVN_DIR} (profils='${MAVEN_PROFILES}', skipTests=${SKIP_TESTS}, log=$LOG_FILE)..."

    run_mvn_build -e -U \
      ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} \
      "${JACOCO_TEST_ARGS[@]}" \
      -Dfile.encoding=UTF-8 \
      -Dproject.reporting.outputEncoding=UTF-8 \
      -Dencoding=UTF-8 \
      clean org.jacoco:jacoco-maven-plugin:0.8.6:prepare-agent \
      test \
      org.jacoco:jacoco-maven-plugin:0.8.6:report \
      -Djava.io.tmpdir="$JAVA_TMP_DIR" \
      > "$LOG_FILE" 2>&1 || handle_failure "$LOG_FILE"
    log_step "Rapport JaCoCo genere avec succes."
    ;;

  "sonar")
    log_step "[1/2] Preparation analyse SonarQube sur $sHost pour $APP_NAME ($TAG_VERSION)..."

    if [ ! -d "$PROJET_GIT_PATH" ]; then
        echo "Dossier du projet introuvable : $PROJET_GIT_PATH. Veuillez lancer le 'build' en premier."
        exit 1
    fi

    if [ -z "$login" ]; then
        echo "Erreur : Token SonarQube manquant (definissez SONAR_TOKEN ou SONAR_TOKEN_${CIBLE})."
        exit 1
    fi

    cd "$PROJET_GIT_PATH"
    load_app_env
    set_profile_args
    projectKey="$(resolve_sonar_project_key)"

    JACOCO_REPORT="$(find "$PROJET_GIT_PATH" -path "*/target/site/jacoco/jacoco.xml" | tr '\n' ',' | sed 's/,$//')"
    if [ -n "${SONAR_PROJECT_DATE:-}" ]; then
        TAG_DATE="${SONAR_PROJECT_DATE}"
        echo "Cle SonarQube : $projectKey | POM dir : $PROJET_MVN_DIR | Date Sonar forcee ($TAG_VERSION) : $TAG_DATE"
    else
        FULL_DATE="$(git -C "$PROJET_GIT_PATH" log -1 --format=%ai "$(git -C "$PROJET_GIT_PATH" describe --tags --abbrev=0 2>/dev/null || echo HEAD)")"
        TAG_DATE="$(echo "$FULL_DATE" | cut -c1-10)"
        echo "Cle SonarQube : $projectKey | POM dir : $PROJET_MVN_DIR | Date tag/commit ($TAG_VERSION) : $TAG_DATE"
    fi

    if [ -z "$JACOCO_REPORT" ]; then
        echo "Warning : Aucun rapport jacoco.xml trouve dans target/site/jacoco/"
    fi

    cd "$PROJET_MVN_DIR"
    LOG_FILE="$PROJET_BASE_PATH/maven_sonar_only_${CIBLE}_${SAFE_TAG_VERSION}.log"

    mvn_m3_1 -e \
      ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} \
      -Dsonar.projectName="$projectName" \
      -Dsonar.projectKey="$projectKey" \
      -Dsonar.host.url="$sHost" \
      -Dsonar.token="$login" \
      -Dsonar.login="$login" \
      -Dsonar.projectVersion="$TAG_VERSION" \
      -Dsonar.projectDate="$TAG_DATE" \
      -Dsonar.coverage.jacoco.xmlReportPaths="$JACOCO_REPORT" \
      -Djava.io.tmpdir="$JAVA_TMP_DIR" \
      org.sonarsource.scanner.maven:sonar-maven-plugin:sonar \
      > "$LOG_FILE" 2>&1 || handle_failure "$LOG_FILE"
    ;;

  *)
    echo "Parametre d'action invalide: '$ACTION'. Utilisez 'build', 'jacoco' ou 'sonar'."
    exit 1
    ;;
esac

echo "----------------------------------------------------"
echo "Succes : L'etape '$ACTION' s'est terminee correctement pour $APP_NAME."
echo "----------------------------------------------------"
exit 0
