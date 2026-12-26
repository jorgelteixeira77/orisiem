#!/usr/bin/env bash
# Instalador idempotente do ORI SIEM para Ubuntu Server (também aceita Debian).
# Não contém segredos padrão e não expõe o dashboard por padrão: bind em 127.0.0.1.
set -Eeuo pipefail
umask 027

COMMAND="install"
DRY_RUN=0
ASSUME_YES=0
MODE="lab"
RUNTIME="native"
BIND_ADDRESS="127.0.0.1"
PORT="8080"
ENABLE_UFW=0
UFW_SOURCE=""
ACK_NO_TLS=0
PURGE=0

SERVICE_USER="ori-siem"
SERVICE_GROUP="ori-siem"
PREFIX="/opt/ori-siem"
APP_DIR="${PREFIX}/app"
VENV_DIR="${PREFIX}/venv"
CONFIG_DIR="/etc/ori-siem"
CONFIG_FILE="${CONFIG_DIR}/ori-siem.env"
DATA_DIR="/var/lib/ori-siem"
LOG_DIR="/var/log/ori-siem"
BACKUP_DIR="/var/backups/ori-siem"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_NAME="ori-siem.service"
HEALTH_SERVICE_NAME="ori-siem-healthcheck.service"
HEALTH_TIMER_NAME="ori-siem-healthcheck.timer"
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
ORI SIEM — instalação automática para Ubuntu Server/Debian

Uso:
  sudo ./install.sh [install|upgrade] [opções]
  sudo ./install.sh backup [--yes]
  sudo ./install.sh uninstall [--purge] [--enable-ufw --ufw-source CIDR] --yes
  ./install.sh healthcheck
  ./install.sh status
  ./install.sh install --dry-run [opções]

Opções:
  --mode lab|production       Perfil de instalação (padrão: lab)
  --runtime native|docker|podman
                              Execução nativa ou em contêiner (padrão: native)
  --bind ENDEREÇO             Endereço do dashboard (padrão: 127.0.0.1)
  --port PORTA                Porta do dashboard (padrão: 8080)
  --enable-ufw                Cria regra UFW restrita à origem informada
  --ufw-source CIDR           Origem permitida no UFW, ex.: 192.168.1.0/24
  --acknowledge-no-tls        Confirma exposição sem TLS (use proxy reverso)
  --purge                     No uninstall, remove dados/config/backups/usuário
  --dry-run                   Mostra ações sem alterar o host
  --yes                       Não pede confirmação interativa
  -h, --help                  Mostra esta ajuda

Exemplos:
  sudo ./install.sh install --mode lab --yes
  sudo ./install.sh install --mode production --runtime docker \
    --bind 127.0.0.1 --port 8080 --yes
  sudo ./install.sh install --mode production --bind 0.0.0.0 \
    --enable-ufw --ufw-source 192.168.1.0/24 --acknowledge-no-tls --yes

Produção: mantenha o bind em 127.0.0.1 atrás de proxy reverso HTTPS
(Nginx/Caddy/Apache), com autenticação e TLS. O dashboard atual é estático.
EOF
}

log() { printf '[ORI SIEM] %s\n' "$*"; }
warn() { printf '[ORI SIEM] AVISO: %s\n' "$*" >&2; }
die() { printf '[ORI SIEM] ERRO: %s\n' "$*" >&2; exit 1; }

quote_command() {
  local arg
  for arg in "$@"; do printf '%q ' "$arg"; done
  printf '\n'
}

run() {
  if (( DRY_RUN )); then
    printf '[dry-run] '
    quote_command "$@"
  else
    "$@"
  fi
}

run_optional() {
  if (( DRY_RUN )); then
    printf '[dry-run] '
    quote_command "$@"
  else
    "$@" || true
  fi
}

# write_file DESTINO MODO DONO GRUPO [only-if-absent] < conteúdo
write_file() {
  local destination="$1" mode="$2" owner="$3" group="$4" only_if_absent="${5:-}"
  local content
  content="$(cat)"
  if [[ "$only_if_absent" == "only-if-absent" && -e "$destination" ]]; then
    log "Preservando arquivo existente: $destination"
    return 0
  fi
  if (( DRY_RUN )); then
    log "[dry-run] escrever $destination (modo $mode, $owner:$group, ${#content} bytes)"
    return 0
  fi
  install -d -m 0755 "$(dirname -- "$destination")"
  local temporary
  temporary="$(mktemp "${destination}.tmp.XXXXXX")"
  trap 'rm -f -- "$temporary"' RETURN
  printf '%s\n' "$content" >"$temporary"
  chown "${owner}:${group}" "$temporary"
  chmod "$mode" "$temporary"
  mv -f -- "$temporary" "$destination"
  trap - RETURN
}

require_root() {
  if (( ! DRY_RUN )) && [[ "${EUID}" -ne 0 ]]; then
    die "execute com sudo/root (ou use --dry-run para revisar)."
  fi
}

confirm() {
  local prompt="$1"
  (( DRY_RUN || ASSUME_YES )) && return 0
  [[ -t 0 ]] || die "confirmação necessária; revise e repita com --yes."
  local answer
  read -r -p "$prompt [s/N] " answer
  [[ "$answer" =~ ^[sS]([iI][mM])?$ ]] || die "operação cancelada."
}

validate_options() {
  [[ "$MODE" == "lab" || "$MODE" == "production" ]] || die "--mode deve ser lab ou production."
  [[ "$RUNTIME" == "native" || "$RUNTIME" == "docker" || "$RUNTIME" == "podman" ]] || \
    die "--runtime deve ser native, docker ou podman."
  [[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1024 && PORT <= 65535 )) || \
    die "--port deve estar entre 1024 e 65535."
  [[ "$BIND_ADDRESS" =~ ^[A-Za-z0-9._:-]+$ ]] || die "endereço de bind inválido."
  if (( ENABLE_UFW )); then
    [[ -n "$UFW_SOURCE" ]] || die "--enable-ufw exige --ufw-source CIDR (não abrimos para o mundo)."
    [[ "$UFW_SOURCE" =~ ^[0-9A-Fa-f:.]+/[0-9]{1,3}$ ]] || die "CIDR do UFW inválido: $UFW_SOURCE"
  fi
  if [[ "$MODE" == "production" && "$BIND_ADDRESS" != "127.0.0.1" && "$BIND_ADDRESS" != "::1" && "$BIND_ADDRESS" != "localhost" ]] && (( ! ACK_NO_TLS )); then
    die "produção fora de localhost exige proxy HTTPS ou --acknowledge-no-tls consciente."
  fi
  [[ -f "$SOURCE_DIR/frontend/dashboard/index.html" ]] || die "execute a partir da raiz do repositório ORI SIEM."
  [[ -d "$SOURCE_DIR/src/siem_soar" ]] || die "código-fonte não encontrado em $SOURCE_DIR/src/siem_soar."
}

check_os() {
  local os_id="desconhecido" os_like="" pretty="desconhecido"
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    os_id="${ID:-desconhecido}"
    os_like="${ID_LIKE:-}"
    pretty="${PRETTY_NAME:-$os_id}"
  fi
  case " $os_id $os_like " in
    *" ubuntu "*|*" debian "*) log "Sistema detectado: $pretty" ;;
    *) die "sistema não suportado ($pretty). Base suportada: Ubuntu Server ou Debian." ;;
  esac
}

apt_install() {
  local packages=("$@")
  run env DEBIAN_FRONTEND=noninteractive apt-get update
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
}

ensure_identity_and_directories() {
  if (( DRY_RUN )); then
    log "[dry-run] garantir grupo/usuário de sistema $SERVICE_GROUP/$SERVICE_USER (sem login)"
  else
    getent group "$SERVICE_GROUP" >/dev/null || groupadd --system "$SERVICE_GROUP"
    if ! id "$SERVICE_USER" >/dev/null 2>&1; then
      useradd --system --gid "$SERVICE_GROUP" --home-dir "$DATA_DIR" \
        --shell /usr/sbin/nologin "$SERVICE_USER"
    fi
  fi

  run install -d -o root -g "$SERVICE_GROUP" -m 0750 "$PREFIX" "$APP_DIR"
  run install -d -o root -g "$SERVICE_GROUP" -m 0750 "$CONFIG_DIR"
  run install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0750 "$DATA_DIR" "$LOG_DIR"
  run install -d -o root -g root -m 0700 "$BACKUP_DIR"
}

sync_application() {
  log "Sincronizando aplicação para $APP_DIR (config/dados preservados fora da árvore do app)."
  run rsync -a --delete \
    --exclude '.git/' --exclude '__pycache__/' --exclude '*.pyc' \
    --exclude 'saida-soar/' --exclude '.venv/' \
    "$SOURCE_DIR/" "$APP_DIR/"
  if (( ! DRY_RUN )); then
    chown -R root:"$SERVICE_GROUP" "$APP_DIR"
    find "$APP_DIR" -type d -exec chmod 0750 {} +
    find "$APP_DIR" -type f -exec chmod 0640 {} +
    chmod 0750 "$APP_DIR/install.sh" 2>/dev/null || true
    local version="desconhecida"
    if git -C "$SOURCE_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
      version="$(git -C "$SOURCE_DIR" rev-parse --short HEAD)"
    fi
    printf '%s\n' "$version" >"$PREFIX/VERSION"
    chown root:"$SERVICE_GROUP" "$PREFIX/VERSION"
    chmod 0640 "$PREFIX/VERSION"
  fi
}

write_configuration() {
  if [[ ! -e "$CONFIG_FILE" ]] || (( DRY_RUN )); then
    write_file "$CONFIG_FILE" 0640 root "$SERVICE_GROUP" <<EOF
# ORI SIEM — configuração local. Não coloque segredos neste arquivo sem cofre/permissões.
ORI_SIEM_MODE=$MODE
ORI_SIEM_RUNTIME=$RUNTIME
ORI_SIEM_BIND=$BIND_ADDRESS
ORI_SIEM_PORT=$PORT
ORI_SIEM_DATA_DIR=$DATA_DIR
ORI_SIEM_LOG_DIR=$LOG_DIR
PYTHONPATH=$APP_DIR/src
PYTHONDONTWRITEBYTECODE=1
EOF
    return 0
  fi

  # Upgrade idempotente: atualiza só chaves gerenciadas e preserva linhas extras.
  local temporary
  temporary="$(mktemp "${CONFIG_FILE}.tmp.XXXXXX")"
  awk -v mode="$MODE" -v runtime="$RUNTIME" -v bind="$BIND_ADDRESS" -v port="$PORT" \
      -v data="$DATA_DIR" -v logs="$LOG_DIR" -v pythonpath="$APP_DIR/src" '
    BEGIN {
      values["ORI_SIEM_MODE"] = mode
      values["ORI_SIEM_RUNTIME"] = runtime
      values["ORI_SIEM_BIND"] = bind
      values["ORI_SIEM_PORT"] = port
      values["ORI_SIEM_DATA_DIR"] = data
      values["ORI_SIEM_LOG_DIR"] = logs
      values["PYTHONPATH"] = pythonpath
      values["PYTHONDONTWRITEBYTECODE"] = "1"
    }
    /^[A-Za-z_][A-Za-z0-9_]*=/ {
      key = $0
      sub(/=.*/, "", key)
      if (key in values) {
        print key "=" values[key]
        seen[key] = 1
        next
      }
    }
    { print }
    END {
      for (key in values) if (!(key in seen)) print key "=" values[key]
    }
  ' "$CONFIG_FILE" >"$temporary"
  chown root:"$SERVICE_GROUP" "$temporary"
  chmod 0640 "$temporary"
  mv -f -- "$temporary" "$CONFIG_FILE"
  log "Configuração atualizada preservando linhas não gerenciadas: $CONFIG_FILE"
}

prepare_native() {
  apt_install python3 python3-venv python3-yaml rsync curl ca-certificates
  if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    run python3 -m venv --system-site-packages "$VENV_DIR"
  else
    log "Ambiente virtual já existe: $VENV_DIR"
  fi
  # PyYAML é a única dependência externa do núcleo (regras/playbooks YAML).
  # Venvs criados antes desta correção podem não enxergá-la: instala do
  # requirements.txt do repositório nesse caso.
  if (( ! DRY_RUN )) && ! "$VENV_DIR/bin/python" -c 'import yaml' >/dev/null 2>&1; then
    run "$VENV_DIR/bin/python" -m pip install -r "$SOURCE_DIR/requirements.txt"
  fi
  if (( ! DRY_RUN )); then
    chown -R root:"$SERVICE_GROUP" "$VENV_DIR"
    chmod 0750 "$VENV_DIR"
  fi
}

prepare_container_packages() {
  apt_install rsync curl ca-certificates
  if [[ "$RUNTIME" == "docker" ]]; then
    apt_install docker.io docker-compose-v2
    run systemctl enable --now docker.service
  else
    apt_install podman podman-compose
  fi
}

write_compose_file() {
  local container_uid="65534" container_gid="65534"
  if (( ! DRY_RUN )) && id "$SERVICE_USER" >/dev/null 2>&1; then
    container_uid="$(id -u "$SERVICE_USER")"
    container_gid="$(id -g "$SERVICE_USER")"
  fi
  write_file "$PREFIX/compose.yml" 0640 root "$SERVICE_GROUP" <<EOF
services:
  ori-siem:
    image: python:3.12-slim
    working_dir: /app
    user: "$container_uid:$container_gid"
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      PYTHONDONTWRITEBYTECODE: "1"
    volumes:
      - $APP_DIR:/app:ro
      - $DATA_DIR:/data
      - $LOG_DIR:/logs
    ports:
      - "$BIND_ADDRESS:$PORT:8080"
    command:
      - python3
      - -m
      - http.server
      - "8080"
      - --bind
      - 0.0.0.0
      - --directory
      - /app/frontend/dashboard
    restart: unless-stopped
EOF
}

write_systemd_units() {
  local exec_start exec_stop="" unit_user="$SERVICE_USER" unit_group="$SERVICE_GROUP"
  local protect_system="strict" private_devices="true" capability_bounding_set=""
  if [[ "$RUNTIME" == "native" ]]; then
    exec_start="$VENV_DIR/bin/python -m http.server \${ORI_SIEM_PORT} --bind \${ORI_SIEM_BIND} --directory $APP_DIR/frontend/dashboard"
  elif [[ "$RUNTIME" == "docker" ]]; then
    # O cliente Docker precisa do socket do daemon; o contêiner em si roda como nobody.
    unit_user="root"; unit_group="root"; protect_system="full"; private_devices="false"
    capability_bounding_set="CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID"
    exec_start="/usr/bin/docker compose -f $PREFIX/compose.yml up"
    exec_stop="/usr/bin/docker compose -f $PREFIX/compose.yml down"
  else
    unit_user="root"; unit_group="root"; protect_system="full"; private_devices="false"
    capability_bounding_set="CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_SYS_ADMIN"
    exec_start="/usr/bin/podman-compose -f $PREFIX/compose.yml up"
    exec_stop="/usr/bin/podman-compose -f $PREFIX/compose.yml down"
  fi

  write_file "$SYSTEMD_DIR/$SERVICE_NAME" 0644 root root <<EOF
[Unit]
Description=ORI SIEM dashboard ($MODE/$RUNTIME)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$unit_user
Group=$unit_group
WorkingDirectory=$APP_DIR
EnvironmentFile=$CONFIG_FILE
ExecStart=$exec_start
${exec_stop:+ExecStop=$exec_stop}
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=$private_devices
ProtectHome=true
ProtectSystem=$protect_system
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=$capability_bounding_set
ReadWritePaths=$DATA_DIR $LOG_DIR

[Install]
WantedBy=multi-user.target
EOF

  write_file "$SYSTEMD_DIR/$HEALTH_SERVICE_NAME" 0644 root root <<EOF
[Unit]
Description=ORI SIEM healthcheck
After=$SERVICE_NAME

[Service]
Type=oneshot
User=$SERVICE_USER
Group=$SERVICE_GROUP
EnvironmentFile=$CONFIG_FILE
ExecStart=$APP_DIR/install.sh healthcheck
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
CapabilityBoundingSet=
EOF

  write_file "$SYSTEMD_DIR/$HEALTH_TIMER_NAME" 0644 root root <<EOF
[Unit]
Description=Executar healthcheck do ORI SIEM periodicamente

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=30s
Persistent=true
Unit=$HEALTH_SERVICE_NAME

[Install]
WantedBy=timers.target
EOF
}

configure_ufw() {
  (( ENABLE_UFW )) || return 0
  apt_install ufw
  log "UFW: permitindo $UFW_SOURCE -> $PORT/tcp (regra idempotente; UFW não é ativado automaticamente)."
  run ufw allow from "$UFW_SOURCE" to any port "$PORT" proto tcp comment 'ORI SIEM dashboard'
  warn "Confira 'sudo ufw status' e ative o UFW conscientemente se ainda não estiver ativo."
}

enable_services() {
  run systemctl daemon-reload
  run systemctl enable "$SERVICE_NAME" "$HEALTH_TIMER_NAME"
  run systemctl restart "$SERVICE_NAME"
  run systemctl restart "$HEALTH_TIMER_NAME"
}

backup_installation() {
  local label="${1:-manual}" timestamp archive
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  archive="$BACKUP_DIR/ori-siem-${label}-${timestamp}.tar.gz"
  if (( DRY_RUN )); then
    log "[dry-run] criar backup $archive (app, config, dados e logs; sem venv)"
    return 0
  fi
  [[ -d "$APP_DIR" ]] || die "ORI SIEM ainda não instalado em $APP_DIR."
  install -d -o root -g root -m 0700 "$BACKUP_DIR"
  local paths=()
  [[ -e "$APP_DIR" ]] && paths+=("${APP_DIR#/}")
  [[ -e "$CONFIG_DIR" ]] && paths+=("${CONFIG_DIR#/}")
  [[ -e "$DATA_DIR" ]] && paths+=("${DATA_DIR#/}")
  [[ -e "$LOG_DIR" ]] && paths+=("${LOG_DIR#/}")
  tar -czf "$archive" -C / "${paths[@]}"
  chmod 0600 "$archive"
  log "Backup criado: $archive"
}

install_or_upgrade() {
  validate_options
  check_os
  require_root
  confirm "Instalar/atualizar ORI SIEM ($MODE/$RUNTIME, $BIND_ADDRESS:$PORT)?"

  if [[ -d "$APP_DIR" && -f "$CONFIG_FILE" ]]; then
    log "Instalação existente detectada; fazendo backup antes da atualização."
    backup_installation "pre-upgrade"
  fi

  if [[ "$RUNTIME" == "native" ]]; then
    prepare_native
  else
    prepare_container_packages
  fi
  ensure_identity_and_directories
  sync_application
  write_configuration
  if [[ "$RUNTIME" != "native" ]]; then
    write_compose_file
  fi
  write_systemd_units
  configure_ufw
  enable_services

  if (( DRY_RUN )); then
    log "[dry-run] instalação simulada; nenhum arquivo/serviço foi alterado."
  else
    healthcheck || die "instalação concluída, mas healthcheck falhou; veja: journalctl -u $SERVICE_NAME -n 100"
    log "ORI SIEM instalado. Dashboard: http://$BIND_ADDRESS:$PORT/"
    log "Produção: publique somente atrás de proxy reverso HTTPS com autenticação."
  fi
}

load_installed_config() {
  [[ -r "$CONFIG_FILE" ]] || return 0
  local key value
  while IFS='=' read -r key value; do
    case "$key" in
      ORI_SIEM_MODE) MODE="$value" ;;
      ORI_SIEM_RUNTIME) RUNTIME="$value" ;;
      ORI_SIEM_BIND) BIND_ADDRESS="$value" ;;
      ORI_SIEM_PORT) PORT="$value" ;;
    esac
  done <"$CONFIG_FILE"
}

healthcheck() {
  load_installed_config
  local bind="${ORI_SIEM_BIND:-$BIND_ADDRESS}" port="${ORI_SIEM_PORT:-$PORT}"
  local check_host="$bind"
  [[ "$check_host" == "0.0.0.0" || "$check_host" == "::" ]] && check_host="127.0.0.1"

  if (( DRY_RUN )); then
    log "[dry-run] verificar systemd, permissões, import Python e HTTP em http://$check_host:$port/"
    return 0
  fi

  local failures=0
  if command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_DIR/$SERVICE_NAME" ]]; then
    if systemctl is-active --quiet "$SERVICE_NAME"; then
      log "systemd: $SERVICE_NAME ativo"
    else
      warn "systemd: $SERVICE_NAME não está ativo"
      failures=$((failures + 1))
    fi
  fi

  if [[ -r "$APP_DIR/frontend/dashboard/index.html" ]]; then
    log "dashboard: arquivos presentes"
  else
    warn "dashboard: index.html não encontrado em $APP_DIR"
    failures=$((failures + 1))
  fi

  if [[ -x "$VENV_DIR/bin/python" ]]; then
    if PYTHONPATH="$APP_DIR/src" "$VENV_DIR/bin/python" -c 'import siem_soar' >/dev/null 2>&1; then
      log "Python: pacote siem_soar importável"
    else
      warn "Python: falha ao importar siem_soar"
      failures=$((failures + 1))
    fi
  fi

  if python3 - "$check_host" "$port" <<'PY'
import sys
import urllib.request

host, port = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as response:
    raise SystemExit(0 if response.status == 200 else 1)
PY
  then
    log "HTTP: dashboard respondeu em http://$check_host:$port/"
  else
    warn "HTTP: dashboard não respondeu em http://$check_host:$port/"
    failures=$((failures + 1))
  fi

  (( failures == 0 ))
}

status_installation() {
  if (( DRY_RUN )); then
    log "[dry-run] systemctl status $SERVICE_NAME $HEALTH_TIMER_NAME; healthcheck"
    return 0
  fi
  systemctl --no-pager --full status "$SERVICE_NAME" "$HEALTH_TIMER_NAME" || true
  healthcheck
}

uninstall_installation() {
  load_installed_config
  validate_options
  require_root
  if (( PURGE )); then
    confirm "Desinstalar ORI SIEM e APAGAR dados, configuração, backups e usuário?"
  else
    confirm "Desinstalar ORI SIEM preservando dados e configuração?"
  fi

  run_optional systemctl disable --now "$HEALTH_TIMER_NAME" "$SERVICE_NAME"
  if [[ "$RUNTIME" == "docker" && -f "$PREFIX/compose.yml" ]]; then
    run_optional docker compose -f "$PREFIX/compose.yml" down
  elif [[ "$RUNTIME" == "podman" && -f "$PREFIX/compose.yml" ]]; then
    run_optional podman-compose -f "$PREFIX/compose.yml" down
  fi
  if (( ENABLE_UFW )); then
    run_optional ufw delete allow from "$UFW_SOURCE" to any port "$PORT" proto tcp
  fi

  run rm -f "$SYSTEMD_DIR/$SERVICE_NAME" "$SYSTEMD_DIR/$HEALTH_SERVICE_NAME" "$SYSTEMD_DIR/$HEALTH_TIMER_NAME"
  run systemctl daemon-reload
  run rm -rf "$APP_DIR" "$VENV_DIR" "$PREFIX/compose.yml" "$PREFIX/VERSION"
  run_optional rmdir "$PREFIX"

  if (( PURGE )); then
    run rm -rf "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR" "$BACKUP_DIR"
    if (( DRY_RUN )); then
      log "[dry-run] remover usuário/grupo $SERVICE_USER/$SERVICE_GROUP"
    else
      userdel "$SERVICE_USER" 2>/dev/null || true
      groupdel "$SERVICE_GROUP" 2>/dev/null || true
    fi
  else
    log "Preservados: $CONFIG_DIR, $DATA_DIR, $LOG_DIR e $BACKUP_DIR"
  fi
  log "Desinstalação concluída."
}

parse_arguments() {
  while (($#)); do
    case "$1" in
      install|upgrade|backup|uninstall|healthcheck|status) COMMAND="$1"; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --yes) ASSUME_YES=1; shift ;;
      --mode) MODE="${2:?valor ausente para --mode}"; shift 2 ;;
      --runtime) RUNTIME="${2:?valor ausente para --runtime}"; shift 2 ;;
      --bind) BIND_ADDRESS="${2:?valor ausente para --bind}"; shift 2 ;;
      --port) PORT="${2:?valor ausente para --port}"; shift 2 ;;
      --enable-ufw) ENABLE_UFW=1; shift ;;
      --ufw-source) UFW_SOURCE="${2:?valor ausente para --ufw-source}"; shift 2 ;;
      --acknowledge-no-tls) ACK_NO_TLS=1; shift ;;
      --purge) PURGE=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "argumento desconhecido: $1 (use --help)" ;;
    esac
  done
}

main() {
  parse_arguments "$@"
  case "$COMMAND" in
    install|upgrade) install_or_upgrade ;;
    backup)
      require_root
      confirm "Criar backup do ORI SIEM em $BACKUP_DIR?"
      backup_installation "manual"
      ;;
    uninstall) uninstall_installation ;;
    healthcheck) healthcheck ;;
    status) status_installation ;;
    *) die "comando desconhecido: $COMMAND" ;;
  esac
}

main "$@"
