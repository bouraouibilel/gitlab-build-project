# Automatisation Livraisons TMA → GitLab CI (Build / JaCoCo / Sonar) → Rapports & GDA (MantisBT)

Ce dépôt fournit une chaîne complète et **indépendante du nom de l'application** pour automatiser l'intégration des livraisons TMA :

```
Zone d'échange (dumpze.sh SFTP ou dossier local)
  └─▶ Interface Web (web/server.py) + Moteur (scripts/sync-projects.py)
        ├─▶ Détection simple des changements par projet (motif ZE + SHA256)
        ├─▶ Transfert / Import vers GitLab (via pipeline GitLab CI, git push ou serveur de build)
        └─▶ Déclenchement automatique Build + Sonar via l'API GitLab CI
              └─▶ Pipeline GitLab CI générique (.gitlab-ci.yml + app-build/build.sh)
                    ├── 0. import  (Import dump ZE -> GitLab si version absente)
                    ├── 1. build   (Clone + Maven sur serveur de build)
                    ├── 2. test    (JaCoCo sur serveur de build)
                    ├── 3. quality (SonarQube sur serveur de build)
                    ├── 4. reports (Diff de code + Vulnérabilités SonarQube)
                    └── 5. mantis  (Création tickets MantisBT dédupliqués par clé Sonar)
```

---

## Arborescence

- `web/server.py` et `web/index.html` : **page web de configuration des projets** (zéro dépendance externe, Python 3 stdlib) permettant d'ajouter/activer des projets, tester les motifs `dumpze.sh`, lancer la synchro ou déclencher Build + Sonar via GitLab.
- `scripts/sync-projects.py` : moteur multi-projets de détection de changements (via `scripts/ze/dumpze.sh` ou dossier local), push GitLab et appel API GitLab CI. Utilisable par le serveur web (planificateur intégré) ou via un `cron` unique.
- `scripts/ze/dumpze.sh` : utilitaire SFTP de récupération des dumps depuis la zone d'échange (`/TMA/*/*/LIVRAISONS/*_dump/*.zip`). Il lit sa configuration depuis l'unique source `config/ze.env` (modèle `config/ze.example.env`), également éditable depuis l'interface web (aucun mot de passe en clair ni duplication dans `projects.json`).
- `scripts/remote/import-tma-zip.sh` : script serveur de build qui décompresse l'archive, détecte les dépôts `.git` inclus et pousse toutes les branches et tags vers GitLab.
- `.gitlab-ci.yml` : pipeline GitLab CI générique (utilise `$CI_PROJECT_NAME`, `$CI_PROJECT_PATH` et `pom.xml`, sans nom d'application codé en dur) exécutant toutes les étapes via SSH sur le serveur de build.
- `app-build/build.sh` : script générique de build/jacoco/sonar piloté par variables d'environnement (`APP_NAME`, `GIT_REPO_URL`, `MAVEN_PROFILES`, `SONAR_PROJECT_KEY`, `SONAR_TOKEN`, etc.) avec auto-détection `groupId:artifactId` depuis `pom.xml`.
- `scripts/ci/generate-diff-report.py` : génère un rapport de diff Git (`HTML`, `Markdown`, `JSON`).
- `scripts/ci/sonar-vulnerabilities-report.py` : interroge l'API REST SonarQube (avec attente Compute Engine `--wait-ce`) et exporte les vulnérabilités (`HTML`, `CSV`, `JSON`).
- `scripts/ci/sync-mantis-tickets.py` : crée un ticket MantisBT par nouvelle vulnérabilité avec déduplication via le marqueur `[SONAR:<issue_key>]`.
- `config/projects.example.json`, `config/ze.example.env` et `config/env.example` : modèles de configuration.

---

## 1. Interface Web de configuration & détection automatique

### Démarrage rapide
```bash
python3 web/server.py --host 0.0.0.0 --port 8080 --auth-user admin --auth-password 'motdepasse'
```
Puis ouvrez `http://<serveur>:8080` dans votre navigateur :
1. Renseignez les **Paramètres globaux** (URL GitLab, token API, mode `dumpze.sh` ou dossier local, serveur de build optionnel, intervalle de synchro).
2. Cliquez sur **Lister dumps ZE** pour vérifier les archives retournées par `scripts/ze/dumpze.sh`.
3. Ajoutez vos projets :
   - **Nom du projet** (pré-remplit automatiquement le motif ZE `/TMA/<NOM>/*/LIVRAISONS/*_dump/*.zip` et le dépôt GitLab),
   - **Activer la synchronisation automatique** (`enabled: true`),
   - **Déclencher automatiquement Build + Sonar sur GitLab après synchro**.
4. **Planification automatique** (un seul mécanisme gère **tous** les projets activés, avec un listing SFTP partagé par cycle — ne jamais créer un `cron` par projet) :
   - **Mode recommandé (planificateur intégré)** : activez le planificateur dans l'interface web (`auto_scheduler_enabled: true`, fréquence par défaut : **15 minutes**, désactivé par défaut). Aucun `cron` n'est nécessaire.
   - **Mode alternatif (`cron` unique)** : laissez le planificateur intégré **désactivé** dans l'interface web et ajoutez une seule tâche globale protégée par `flock` :
     ```cron
     */15 * * * * /usr/bin/flock -n /tmp/tma-sync.lock /usr/bin/python3 /opt/tma-sync/scripts/sync-projects.py >> /opt/tma-sync/logs/cron.log 2>&1
     ```

> La détection des changements est volontairement simple : si le dernier chemin `.zip` correspondant au motif du projet diffère du précédent (ou si son SHA256 change), il est téléchargé, poussé vers GitLab, puis le pipeline Build + Sonar est déclenché.

---

## 2. Déploiement sur serveur RHEL / AlmaLinux

### Prérequis
- Python **3.9+** (`python3 --version` ; sur RHEL/AlmaLinux 8, installer `python39` ou `python3.11`)
- `bash`, `ssh`, `scp`, `sftp`, `sshpass` (pour l'authentification SFTP par mot de passe si utilisée dans `config/ze.env`)
- Aucune dépendance Python externe (`pip` inutile)

### Installation (via Git ou archive `.zip`)
1. Générer une archive propre depuis le poste source (exclut automatiquement `.venv/`, `.idea/`, `logs/`, `state/`, secrets) :
   ```bash
   git archive -o tma-sync.zip HEAD
   ```
2. Sur le serveur RHEL / AlmaLinux :
   ```bash
   sudo mkdir -p /opt/tma-sync
   sudo unzip tma-sync.zip -d /opt/tma-sync
   cd /opt/tma-sync
   chmod +x scripts/ze/dumpze.sh scripts/remote/import-tma-zip.sh app-build/build.sh
   cp config/ze.example.env config/ze.env
   cp config/projects.example.json config/projects.json
   chmod 600 config/ze.env config/projects.json
   ```
3. *(SELinux & Pare-feu)* :
   ```bash
   sudo restorecon -Rv /opt/tma-sync
   sudo firewall-cmd --permanent --add-port=8080/tcp
   sudo firewall-cmd --reload
   ```

### Service `systemd` (`/etc/systemd/system/tma-sync.service`)
```ini
[Unit]
Description=TMA Sync Web UI & Scheduler
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tma-sync
WorkingDirectory=/opt/tma-sync
ExecStart=/usr/bin/python3 /opt/tma-sync/web/server.py --host 0.0.0.0 --port 8080 --auth-user admin --auth-password 'CHANGE_ME'
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```
Activation :
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tma-sync
sudo systemctl status tma-sync
```

### Alternative Docker (recommandée sur RHEL 7 / sans Python 3)
Si le serveur ne dispose pas de Python 3.9+ (ex. RHEL 7 avec Python 2.7), utilisez `Dockerfile` + `docker-compose.yml` :
```bash
cd /opt/tma-sync
# Modifier WEB_AUTH_PASS (et WEB_BASE_PATH si besoin) dans docker-compose.yml
docker-compose up -d --build   # ou : docker compose up -d --build
docker logs -f tma-sync
```
*(Si vous aviez créé le service `systemd` `tma-sync`, désactivez-le d'abord : `sudo systemctl disable --now tma-sync`.)*

---

## 3. Mise en place serveur de build distant

1. Copier `scripts/remote/import-tma-zip.sh` dans `/opt/gitdata/tma-import/import-tma-zip.sh` et le rendre exécutable (`chmod +x`).
2. Configurer `/opt/gitdata/tma-import/import-tma.env` (chargé automatiquement par le script) :
   ```bash
   GITLAB_BASE_URL="git@gitlab.exemple.local:applis"
   # "nested" -> git@gitlab.exemple.local:applis/<repo>/<repo>.git
   # "flat"   -> git@gitlab.exemple.local:applis/<repo>.git
   # "origin" -> conserve le remote origin présent dans le .git du zip
   GITLAB_URL_MODE="nested"
   ```
3. *(Optionnel)* Pour des dépôts dont le nom diffère de l'URL GitLab, créer `/opt/gitdata/tma-import/repos.conf` (`nom_dossier=git@...`).

---

## 4. Pipeline CI/CD générique (`.gitlab-ci.yml` + `app-build/build.sh`)

Le couple `.gitlab-ci.yml` + `app-build/build.sh` permet d'utiliser **ce dépôt directement comme projet GitLab CI central (builder)** (renseigné dans les paramètres globaux sous `gitlab_ci_project_path` + `gitlab_ci_ref`) qui pilote le build/JaCoCo/Sonar de **toutes** les applications :
- `APP_NAME` est transmis par l'UI (ou déduit de `$CI_PROJECT_NAME`).
- `GIT_REPO_URL` pointe vers le dépôt Git de l'application à cloner sur le serveur de build (`/opt/gitdata/${APP_NAME}`).
- `POM_SUBDIR` permet d'indiquer un sous-répertoire si le `pom.xml` parent est dans un sous-module (ex. `mon-appli-parent`).
- `MAVEN_PROFILES` permet de passer les profils Maven propres à chaque projet (ex. `profil1,profil2`), ou via `.ci-app.env` à la racine du dépôt applicatif.
- La clé SonarQube est auto-détectée depuis `${POM_SUBDIR}/pom.xml` (ou `pom.xml` racine) si `SONAR_PROJECT_KEY` n'est pas renseigné.

---

## 5. Variables GitLab CI/CD (`Settings → CI/CD → Variables`)

| Variable | Description |
|---|---|
| `SSH_USER` / `SSH_HOST` | Utilisateur et hôte/IP du serveur de build SSH |
| `SSH_PRIVATE_KEY` | Clé privée SSH permettant la connexion vers `${SSH_USER}@${SSH_HOST}` *(Masked)* |
| `GIT_SSH_HOST` | Hôte/IP GitLab pour le clone depuis le serveur de build (défaut : `$CI_SERVER_HOST`) |
| `SONAR_TOKEN_<ID>` | Token par serveur SonarQube (ex. `SONAR_TOKEN_SONAR_1`, ou `SONAR_TOKEN` en fallback) *(Masked)* |
| `SONAR_TARGETS` | Optionnel : liste multi-serveurs `id\|url,id2\|url2` transmise automatiquement par l'UI |
| `PIPELINE_MODE` | `full` (Build + JaCoCo + Sonar) ou `sonar_only` (déploie Sonar sur Build+JaCoCo existants) |
| `SONAR_PROJECT_KEY` | Clé SonarQube (optionnelle : auto-détectée depuis `pom.xml`) |
| `MAVEN_PROFILES` | Profils Maven optionnels (ex. `profil1,profil2`) |
| `POM_SUBDIR` | Sous-répertoire du `pom.xml` parent si non situé à la racine (ex. `mon-appli-parent`) |
| `MANTIS_URL` | URL de votre instance GDA / MantisBT |
| `MANTIS_API_TOKEN` | Token API REST MantisBT *(Masked)* |
| `MANTIS_PROJECT_ID` | ID numérique du projet cible dans MantisBT |
| `MANTIS_CATEGORY` | Catégorie des tickets (ex. `Securite` ou `General`) |
| `MANTIS_MIN_SEVERITY` | Sévérité minimale (`MAJOR`, `CRITICAL`, `BLOCKER`, etc.) |
| `MANTIS_DRY_RUN` | `true` par défaut (simulation). Passer à `false` en production. |
