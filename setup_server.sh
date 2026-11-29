#!/bin/bash
#
# setup_server.sh - provisionamento de gateway + proxy em Debian/Ubuntu
#
# Roda uma vez, como root, logo após a instalação do sistema. Entrega:
#   * Gateway NAT com firewall (iptables/ip6tables) persistente via systemd
#   * Proxy Squid (opcionalmente transparente) com lista de bloqueio
#   * DHCP + DNS (dnsmasq) e NTP (chrony) para a LAN
#   * Hardening: sysctl, sshd, fail2ban, atualizações automáticas de segurança
#   * Operação: gateway-status, backup semanal das configs, vnstat, log rotacionado
#   * VPN WireGuard, bloqueio de anúncios no DNS, relatórios do Squid (sarg)
#   * Monitoramento (Prometheus + node_exporter)
#   * Hardening geral: sysctl, módulos, auditd, AppArmor, PAM, sudo, sshd, lynis
#
# Pode ser executado novamente: os arquivos são regravados e os originais do
# sistema ficam preservados com o sufixo .orig.
#
# Uso: ./setup_server.sh [opções]   (veja --help)

set -Eeuo pipefail

readonly VERSION="3.0"
readonly LOG=/var/log/setup_server.log
readonly CONF=/etc/gateway.conf

# ---------------------------------------------------------------- padrões --
WAN_IF=""
LAN_IF=""
LAN_IP="192.168.0.1/24"
NEW_HOSTNAME=""
TIMEZONE="America/Sao_Paulo"
ENABLE_DHCP=1
TRANSPARENT=0
ALLOW_SSH_WAN=1
ASSUME_YES=0
DO_REBOOT=0
ENABLE_VPN=1
VPN_NET="10.8.0.0/24"
VPN_PORT=51820
VPN_ENDPOINT=""
ENABLE_ADBLOCK=1
ENABLE_REPORTS=1
ENABLE_MONITORING=1
SSH_KEYS_ONLY=0
CACHE_MGR="webmaster"

usage() {
    cat <<EOL
setup_server.sh $VERSION - gateway + proxy

Uso: $0 [opções]

  --wan-if IF          interface de saída (padrão: a da rota default)
  --lan-if IF          interface da rede interna (padrão: 1ª NIC física restante)
  --lan-ip IP/PREFIXO  IP do servidor na LAN, se a NIC ainda não tiver
                       (padrão: $LAN_IP)
  --hostname NOME      define o hostname do servidor
  --timezone TZ        fuso horário (padrão: $TIMEZONE)
  --no-dhcp            não configurar DHCP+DNS (dnsmasq)
  --transparent        proxy transparente (redireciona HTTP da LAN ao Squid)
  --no-wan-ssh         aceitar SSH somente da LAN (padrão: também da WAN, com rate limit)
  --ssh-keys-only      desativa login SSH por senha (só aplica se já houver chave autorizada)
  --no-vpn             não configurar a VPN WireGuard (wg0, $VPN_NET, udp/$VPN_PORT)
  --vpn-endpoint HOST  IP/DNS público usado nos clientes VPN (padrão: IP da WAN)
  --no-adblock         não bloquear anúncios/rastreadores no DNS
  --no-reports         não instalar relatórios do Squid (sarg + nginx na porta 8080)
  --no-monitoring      não instalar Prometheus + node_exporter (porta 9090)
  --cache-mgr CONTATO  contato do administrador exibido nas páginas de erro do Squid
                       (padrão: $CACHE_MGR)
  -y, --yes            não fazer perguntas
  --reboot             reiniciar ao final
  -h, --help           esta ajuda
EOL
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --wan-if)      WAN_IF="${2:?falta valor}"; shift 2 ;;
        --lan-if)      LAN_IF="${2:?falta valor}"; shift 2 ;;
        --lan-ip)      LAN_IP="${2:?falta valor}"; shift 2 ;;
        --hostname)    NEW_HOSTNAME="${2:?falta valor}"; shift 2 ;;
        --timezone)    TIMEZONE="${2:?falta valor}"; shift 2 ;;
        --no-dhcp)     ENABLE_DHCP=0; shift ;;
        --transparent) TRANSPARENT=1; shift ;;
        --no-wan-ssh)  ALLOW_SSH_WAN=0; shift ;;
        --ssh-keys-only)  SSH_KEYS_ONLY=1; shift ;;
        --no-vpn)         ENABLE_VPN=0; shift ;;
        --vpn-endpoint)   VPN_ENDPOINT="${2:?falta valor}"; shift 2 ;;
        --no-adblock)     ENABLE_ADBLOCK=0; shift ;;
        --no-reports)     ENABLE_REPORTS=0; shift ;;
        --no-monitoring)  ENABLE_MONITORING=0; shift ;;
        --cache-mgr)      CACHE_MGR="${2:?falta valor}"; shift 2 ;;
        -y|--yes)      ASSUME_YES=1; shift ;;
        --reboot)      DO_REBOOT=1; shift ;;
        -h|--help)     usage; exit 0 ;;
        *) echo "Opção desconhecida: $1" >&2; usage >&2; exit 1 ;;
    esac
done

# ---------------------------------------------------------------- helpers --
log()  { printf '%s [%-5s] %s\n' "$(date '+%F %T')" "$1" "${*:2}"; }
info() { log INFO "$@"; }
warn() { log WARN "$@" >&2; }
die()  { log ERROR "$@" >&2; exit 1; }
section() { echo; info "--- $* ---"; }

trap 'die "falha na linha $LINENO: $BASH_COMMAND"' ERR

# put DESTINO [MODO]  <<< conteúdo
# Grava o arquivo (stdin). Na primeira alteração de um arquivo existente,
# guarda o original como DESTINO.orig.
put() {
    local dest=$1 mode=${2:-644} tmp
    tmp=$(mktemp)
    cat > "$tmp"
    mkdir -p "$(dirname "$dest")"
    if [[ -f "$dest" && ! -e "$dest.orig" ]] && ! cmp -s "$tmp" "$dest"; then
        cp -a "$dest" "$dest.orig"
    fi
    install -m "$mode" "$tmp" "$dest"
    rm -f "$tmp"
}

ip2int() { local IFS=.; local a b c d; read -r a b c d <<<"$1"; echo $(( (a<<24)|(b<<16)|(c<<8)|d )); }
int2ip() { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }
net_of() {  # 192.168.0.5/24 -> 192.168.0.0/24
    local ip=${1%/*} p=${1#*/} mask
    mask=$(( (0xFFFFFFFF << (32-p)) & 0xFFFFFFFF ))
    echo "$(int2ip $(( $(ip2int "$ip") & mask )))/$p"
}

# ---------------------------------------------------------- pré-requisitos --
[[ $EUID -eq 0 ]] || die "execute como root (su - ou sudo)."
command -v apt-get >/dev/null || die "distribuição não suportada (apt-get ausente)."
[[ "$LAN_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/([0-9]|[12][0-9]|3[0-2])$ ]] \
    || die "--lan-ip inválido: $LAN_IP"

exec > >(tee -a "$LOG") 2>&1
# shellcheck disable=SC1091
OS_NAME="$(. /etc/os-release; echo "$PRETTY_NAME")"
info "setup_server.sh $VERSION iniciado em $(hostname) ($OS_NAME)"

section "Conectividade"
ping -c 1 -W 3 8.8.8.8 &>/dev/null || die "sem acesso à internet."

# -------------------------------------------------------------- interfaces --
section "Interfaces de rede"
[[ -n "$WAN_IF" ]] || WAN_IF="$(ip route show default | awk '{print $5; exit}')"
[[ -n "$WAN_IF" ]] || die "interface WAN não detectada, use --wan-if."

if [[ -z "$LAN_IF" ]]; then
    for path in /sys/class/net/*; do
        i=${path##*/}
        [[ "$i" == lo || "$i" == "$WAN_IF" ]] && continue
        [[ -e "$path/device" ]] || continue          # apenas NICs reais/virtio
        LAN_IF=$i
        break
    done
fi

SINGLE_NIC=0
if [[ -z "$LAN_IF" ]]; then
    warn "apenas uma interface ($WAN_IF): modo proxy, sem NAT nem DHCP."
    SINGLE_NIC=1
    LAN_IF=$WAN_IF
    ENABLE_DHCP=0
fi
if [[ $SINGLE_NIC -eq 1 && $ENABLE_VPN -eq 1 ]]; then
    warn "VPN exige modo gateway (duas interfaces): desativada."
    ENABLE_VPN=0
fi
[[ $ENABLE_DHCP -eq 0 ]] && ENABLE_ADBLOCK=0   # o bloqueio de anúncios usa o dnsmasq
info "WAN=$WAN_IF LAN=$LAN_IF modo=$([[ $SINGLE_NIC -eq 1 ]] && echo proxy || echo gateway)"

# ------------------------------------------------------------ sistema base --
section "Hostname e fuso horário"
if [[ -n "$NEW_HOSTNAME" ]]; then
    hostnamectl set-hostname "$NEW_HOSTNAME"
    sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t$NEW_HOSTNAME/" /etc/hosts
    info "hostname: $NEW_HOSTNAME"
fi
if timedatectl set-timezone "$TIMEZONE" 2>/dev/null; then
    info "fuso horário: $TIMEZONE"
else
    warn "fuso horário '$TIMEZONE' inválido, mantendo o atual."
fi

section "Pacotes"
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -y -qq -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef)
"${APT[@]}" update
PKGS=(
    iptables squid chrony fail2ban openssh-server unattended-upgrades vnstat
    curl ca-certificates
    # ferramentas de diagnóstico
    htop iftop tcpdump mtr-tiny dnsutils net-tools conntrack ncdu rsync tmux vim
)
PKGS+=(
    # hardening e auditoria
    auditd apparmor apparmor-utils libpam-pwquality lynis debsums
)
[[ $ENABLE_DHCP -eq 1 ]] && PKGS+=(dnsmasq)
[[ $ENABLE_VPN -eq 1 ]] && PKGS+=(wireguard-tools qrencode)
[[ $ENABLE_REPORTS -eq 1 ]] && PKGS+=(sarg nginx)
[[ $ENABLE_MONITORING -eq 1 ]] && PKGS+=(prometheus prometheus-node-exporter)
"${APT[@]}" install "${PKGS[@]}"
"${APT[@]}" upgrade

# ----------------------------------------------------------------- LAN IP --
if [[ $SINGLE_NIC -eq 0 || -n "$(ip -4 -o addr show dev "$LAN_IF" scope global)" ]]; then
    section "Interface LAN ($LAN_IF)"
    CUR_ADDR="$(ip -4 -o addr show dev "$LAN_IF" scope global | awk '{print $4; exit}')"
    if [[ -n "$CUR_ADDR" ]]; then
        LAN_IP=$CUR_ADDR
        info "interface já possui IP: $LAN_IP"
    else
        info "atribuindo $LAN_IP a $LAN_IF"
        if command -v nmcli >/dev/null && systemctl is-active --quiet NetworkManager; then
            nmcli con delete lan-gateway &>/dev/null || true
            nmcli con add type ethernet ifname "$LAN_IF" con-name lan-gateway \
                ipv4.method manual ipv4.addresses "$LAN_IP" ipv6.method ignore >/dev/null
            nmcli con up lan-gateway >/dev/null
        else
            put /etc/network/interfaces.d/lan-gateway <<EOL
# gerado por setup_server.sh
auto $LAN_IF
iface $LAN_IF inet static
    address $LAN_IP
EOL
            ip link set "$LAN_IF" up
            ip addr add "$LAN_IP" dev "$LAN_IF"
        fi
    fi
fi
LAN_NET="$(net_of "$LAN_IP")"
LAN_HOST="${LAN_IP%/*}"
info "rede LAN $LAN_NET, servidor em $LAN_HOST"

# ------------------------------------------------------- config compartilhada --
section "Configuração central ($CONF)"
VPN_PREFIX3="${VPN_NET%.*}"                      # 10.8.0
if [[ -z "$VPN_ENDPOINT" ]]; then
    VPN_ENDPOINT="$(ip -4 -o addr show dev "$WAN_IF" scope global | awk '{print $4; exit}')"
    VPN_ENDPOINT="${VPN_ENDPOINT%/*}"
fi
put "$CONF" 644 <<EOL
# Gerado por setup_server.sh $VERSION - lido por gateway.sh e gateway-status.
# Após alterar: systemctl restart gateway
WAN_IF="$WAN_IF"
LAN_IF="$LAN_IF"
LAN_NET="$LAN_NET"
SINGLE_NIC=$SINGLE_NIC
ENABLE_DHCP=$ENABLE_DHCP
TRANSPARENT=$TRANSPARENT
ALLOW_SSH_WAN=$ALLOW_SSH_WAN
LAN_HOST="$LAN_HOST"
ENABLE_VPN=$ENABLE_VPN
VPN_NET="$VPN_NET"
VPN_PORT=$VPN_PORT
VPN_ENDPOINT="$VPN_ENDPOINT"
ENABLE_REPORTS=$ENABLE_REPORTS
ENABLE_MONITORING=$ENABLE_MONITORING
EOL

# ------------------------------------------------------------------ kernel --
section "Parâmetros de kernel"
put /etc/sysctl.d/99-gateway.conf <<'EOL'
# roteamento
net.ipv4.ip_forward = 1
# proteção contra spoofing / redirecionamentos
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
# DoS / ICMP
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
# tabela de conntrack dimensionada para um gateway
net.netfilter.nf_conntrack_max = 131072
# serviços podem escutar no IP da LAN/VPN antes de a interface subir
net.ipv4.ip_nonlocal_bind = 1
# anti-spoofing: registrar pacotes com origem impossível
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.tcp_rfc1337 = 1
# kernel
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.sysrq = 0
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
# sistema de arquivos
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOL
modprobe nf_conntrack 2>/dev/null || true
echo nf_conntrack > /etc/modules-load.d/gateway.conf
sysctl -q --system >/dev/null || warn "alguns parâmetros sysctl não são suportados por este kernel."

# ---------------------------------------------------------------- firewall --
section "Firewall (gateway.sh / gateway.service)"
put /usr/local/sbin/gateway.sh 750 <<'EOL'
#!/bin/bash
# Firewall e NAT. Reaplicado a cada boot por gateway.service.
# Parâmetros em /etc/gateway.conf.
set -e
source /etc/gateway.conf

# ---- IPv4 ----
iptables -F
iptables -t nat -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# Pacotes malformados e varreduras (NULL, XMAS, SYN+FIN, SYN+RST)
iptables -A INPUT -p tcp ! --syn -m conntrack --ctstate NEW -j DROP
iptables -A INPUT -p tcp --tcp-flags ALL NONE -j DROP
iptables -A INPUT -p tcp --tcp-flags ALL ALL -j DROP
iptables -A INPUT -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP
iptables -A INPUT -p tcp --tcp-flags SYN,RST SYN,RST -j DROP

# Anti-spoofing: a rede interna não pode chegar pela WAN
if [[ "$SINGLE_NIC" != "1" ]]; then
    iptables -A INPUT -i "$WAN_IF" -s "$LAN_NET" -j DROP
fi

# VPN WireGuard: porta aberta na WAN; clientes autenticados tratados como confiáveis
if [[ "$ENABLE_VPN" == "1" ]]; then
    iptables -A INPUT -i "$WAN_IF" -p udp --dport "$VPN_PORT" -j ACCEPT
    iptables -A INPUT -i wg0 -s "$VPN_NET" -j ACCEPT
fi

# SSH: da WAN com limite de 10 conexões novas/min por origem, ou só da LAN
if [[ "$ALLOW_SSH_WAN" == "1" ]]; then
    iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
        -m recent --name SSH --update --seconds 60 --hitcount 10 -j DROP
    iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
        -m recent --name SSH --set -j ACCEPT
else
    iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p tcp --dport 22 -j ACCEPT
fi

# Serviços oferecidos à LAN
iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p tcp --dport 3128 -j ACCEPT   # squid
if [[ "$TRANSPARENT" == "1" ]]; then
    iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p tcp --dport 3129 -j ACCEPT
fi
iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p udp --dport 123 -j ACCEPT    # ntp
if [[ "$ENABLE_DHCP" == "1" ]]; then
    iptables -A INPUT -i "$LAN_IF" -p udp --dport 67 -j ACCEPT               # dhcp
    iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p udp --dport 53 -j ACCEPT # dns
    iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p tcp --dport 53 -j ACCEPT
fi
iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p icmp --icmp-type echo-request \
    -m limit --limit 10/second --limit-burst 20 -j ACCEPT
if [[ "$ENABLE_REPORTS" == "1" ]]; then
    iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p tcp --dport 8080 -j ACCEPT   # relatórios
fi
if [[ "$ENABLE_MONITORING" == "1" ]]; then
    iptables -A INPUT -i "$LAN_IF" -s "$LAN_NET" -p tcp --dport 9090 -j ACCEPT   # prometheus
fi

# Registra (com limite) o que for descartado em INPUT
iptables -A INPUT -m limit --limit 5/min --limit-burst 10 \
    -j LOG --log-prefix "FW-DROP: " --log-level 4

if [[ "$SINGLE_NIC" != "1" ]]; then
    # LAN -> internet com NAT
    iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP
    iptables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    iptables -A FORWARD -i "$LAN_IF" -o "$WAN_IF" -s "$LAN_NET" -j ACCEPT
    iptables -t nat -A POSTROUTING -s "$LAN_NET" -o "$WAN_IF" -j MASQUERADE

    # Clientes VPN: acesso à internet (com NAT) e à LAN
    if [[ "$ENABLE_VPN" == "1" ]]; then
        iptables -A FORWARD -i wg0 -s "$VPN_NET" -j ACCEPT
        iptables -t nat -A POSTROUTING -s "$VPN_NET" -o "$WAN_IF" -j MASQUERADE
    fi

    # Proxy transparente: HTTP de clientes que não são o próprio servidor
    if [[ "$TRANSPARENT" == "1" ]]; then
        iptables -t nat -A PREROUTING -i "$LAN_IF" -s "$LAN_NET" -p tcp --dport 80 \
            -j REDIRECT --to-port 3129
    fi
fi

# ---- IPv6: sem roteamento; ICMPv6 e DHCPv6 liberados para o host funcionar ----
if command -v ip6tables >/dev/null; then
    ip6tables -F
    ip6tables -X
    ip6tables -P INPUT DROP
    ip6tables -P FORWARD DROP
    ip6tables -P OUTPUT ACCEPT
    ip6tables -A INPUT -i lo -j ACCEPT
    ip6tables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ip6tables -A INPUT -p ipv6-icmp -j ACCEPT
    ip6tables -A INPUT -p udp --dport 546 -j ACCEPT
fi
EOL

put /etc/systemd/system/gateway.service <<'EOL'
[Unit]
Description=Gateway (firewall + NAT)
After=network-online.target
Wants=network-online.target
Before=squid.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/gateway.sh

[Install]
WantedBy=multi-user.target
EOL

# ------------------------------------------------------------------- squid --
section "Squid"
systemctl stop squid 2>/dev/null || true
[[ -e /etc/squid/bloqueio.txt ]] || install -m 644 /dev/null /etc/squid/bloqueio.txt

INTERCEPT_LINE=""
[[ $TRANSPARENT -eq 1 ]] && INTERCEPT_LINE="http_port 3129 intercept"

put /etc/squid/squid.conf <<EOL
# gerado por setup_server.sh $VERSION - original em squid.conf.orig
http_port 3128
$INTERCEPT_LINE
visible_hostname Squid-Server
cache_mgr $CACHE_MGR

# cache
cache_mem 64 MB
maximum_object_size 64 MB
cache_dir ufs /var/spool/squid 1000 16 256

# logs
access_log /var/log/squid/access.log
cache_log /var/log/squid/cache.log

# ACLs
acl redelocal src $LAN_NET
acl bloqueio url_regex -i "/etc/squid/bloqueio.txt"
acl SSL_ports port 443
acl Safe_ports port 80 21 443 70 210 1025-65535
acl CONNECT method CONNECT

# regras (a ordem importa)
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access deny manager
http_access deny bloqueio
http_access allow localhost
http_access allow redelocal
http_access deny all

# privacidade e hardening
forwarded_for delete
via off
httpd_suppress_version_string on
EOL

mkdir -p /var/spool/squid /var/log/squid
chown -R proxy:proxy /var/spool/squid /var/log/squid /etc/squid/bloqueio.txt
squid -k parse
squid -z -N 2>/dev/null || true

# ----------------------------------------------------------------- dnsmasq --
if [[ $ENABLE_DHCP -eq 1 ]]; then
    section "DHCP + DNS (dnsmasq)"
    if (( ${LAN_NET#*/} > 24 )); then
        warn "rede menor que /24: DHCP desativado."
        sed -i 's/^ENABLE_DHCP=.*/ENABLE_DHCP=0/' "$CONF"
        ENABLE_DHCP=0
        ENABLE_ADBLOCK=0
        systemctl disable --now dnsmasq 2>/dev/null || true
    else
        BASE=$(ip2int "${LAN_NET%/*}")
        RANGE_START=$(int2ip $((BASE + 100)))
        RANGE_END=$(int2ip $((BASE + 199)))
        DNS_EXTRA=""
        if [[ $ENABLE_VPN -eq 1 ]]; then
            DNS_EXTRA+=$'interface=wg0\nno-dhcp-interface=wg0\n'
        fi
        if [[ $ENABLE_ADBLOCK -eq 1 ]]; then
            [[ -e /etc/dnsmasq.blocklist ]] || install -m 644 /dev/null /etc/dnsmasq.blocklist
            DNS_EXTRA+=$'addn-hosts=/etc/dnsmasq.blocklist\n'
        fi
        put /etc/dnsmasq.d/gateway.conf <<EOL
# gerado por setup_server.sh $VERSION
interface=$LAN_IF
${DNS_EXTRA}bind-dynamic
domain-needed
bogus-priv
cache-size=1000
dhcp-range=$RANGE_START,$RANGE_END,12h
dhcp-option=option:router,$LAN_HOST
dhcp-option=option:dns-server,$LAN_HOST
dhcp-option=option:ntp-server,$LAN_HOST
EOL
        info "faixa DHCP: $RANGE_START - $RANGE_END"
    fi
fi

# ------------------------------------------------------------------ chrony --
section "NTP (chrony)"
put /etc/chrony/conf.d/gateway.conf <<EOL
# gerado por setup_server.sh $VERSION
allow $LAN_NET
EOL

# ------------------------------------------------------------ sshd/fail2ban --
section "SSH e fail2ban"
SSH_EXTRA=""
if [[ $SSH_KEYS_ONLY -eq 1 ]]; then
    if [[ -n "$(find /root/.ssh /home/*/.ssh -name authorized_keys -size +0 -print -quit 2>/dev/null)" ]]; then
        SSH_EXTRA="PasswordAuthentication no"
        info "login SSH por senha desativado (chave autorizada encontrada)"
    else
        warn "--ssh-keys-only ignorado: nenhuma chave em authorized_keys (evita se trancar para fora)."
    fi
fi
put /etc/ssh/sshd_config.d/10-gateway.conf <<EOL
# gerado por setup_server.sh $VERSION
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 30
PermitEmptyPasswords no
PermitUserEnvironment no
X11Forwarding no
AllowAgentForwarding no
UseDNS no
LogLevel VERBOSE
ClientAliveInterval 300
ClientAliveCountMax 2
Banner /etc/issue.net
$SSH_EXTRA
EOL
if sshd -t; then
    systemctl reload ssh
else
    warn "sshd_config inválido, removendo drop-in."
    rm -f /etc/ssh/sshd_config.d/10-gateway.conf
fi

put /etc/fail2ban/jail.d/gateway.local <<EOL
# gerado por setup_server.sh $VERSION
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 $LAN_NET
bantime  = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true
backend = systemd

# reincidentes: quem é banido 3 vezes em 1 dia fica 1 semana fora
[recidive]
enabled  = true
backend  = auto
bantime  = 1w
findtime = 1d
maxretry = 3
EOL

# --------------------------------------------------------------- hardening --
section "Hardening do sistema"

# protocolos e sistemas de arquivos raramente usados (superfície de ataque)
put /etc/modprobe.d/gateway-blacklist.conf <<'EOL'
install dccp /bin/false
install sctp /bin/false
install rds /bin/false
install tipc /bin/false
install cramfs /bin/false
install freevxfs /bin/false
install hfs /bin/false
install hfsplus /bin/false
install jffs2 /bin/false
EOL

# sem core dumps (podem vazar memória de processos)
put /etc/security/limits.d/10-gateway.conf <<'EOL'
* hard core 0
EOL
put /etc/systemd/coredump.conf.d/gateway.conf <<'EOL'
[Coredump]
Storage=none
ProcessSizeMax=0
EOL

# journal persistente e com tamanho limitado
put /etc/systemd/journald.conf.d/gateway.conf <<'EOL'
[Journal]
Storage=persistent
SystemMaxUse=500M
MaxRetentionSec=3month
EOL
systemctl restart systemd-journald

# umask padrão e política de senhas
sed -i 's/^UMASK.*/UMASK           027/' /etc/login.defs
put /etc/security/pwquality.conf <<'EOL'
minlen = 12
minclass = 3
maxrepeat = 3
EOL

# aviso legal no login
put /etc/issue.net <<'EOL'
Acesso restrito a pessoal autorizado. Atividades sao registradas e monitoradas.
EOL

# serviços desnecessários em um servidor
for svc in avahi-daemon cups cups-browsed bluetooth rpcbind ModemManager; do
    if systemctl cat "$svc.service" &>/dev/null; then
        systemctl disable --now "$svc.service" &>/dev/null || true
        systemctl disable --now "$svc.socket" &>/dev/null || true
        info "serviço desnecessário desativado: $svc"
    fi
done

# /dev/shm sem execução, suid e dispositivos
if ! grep -qE '^[[:space:]]*tmpfs[[:space:]]+/dev/shm' /etc/fstab; then
    echo 'tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec 0 0' >> /etc/fstab
    mount -o remount /dev/shm 2>/dev/null || warn "remount de /dev/shm no próximo boot."
fi

# permissões
chmod 700 /root
if [[ -f /etc/crontab ]]; then chmod 600 /etc/crontab; fi

# sudo com pty e log próprio
if command -v visudo >/dev/null; then
    put /etc/sudoers.d/10-gateway 440 <<'EOL'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=5
EOL
    if ! visudo -cf /etc/sudoers.d/10-gateway >/dev/null; then
        warn "sudoers inválido, removendo drop-in."
        rm -f /etc/sudoers.d/10-gateway
    fi
fi

# auditoria de arquivos e eventos sensíveis
put /etc/audit/rules.d/gateway.rules 640 <<'EOL'
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /etc/gateway.conf -p wa -k gateway
-w /usr/local/sbin/gateway.sh -p wa -k gateway
-w /etc/squid/ -p wa -k squid
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
EOL
augenrules --load >/dev/null 2>&1 || warn "não foi possível carregar as regras do auditd agora (aplicadas no boot)."

# AppArmor
systemctl enable --now apparmor >/dev/null 2>&1 || warn "AppArmor indisponível neste kernel."

# ----------------------------------------------------------------- wireguard --
if [[ $ENABLE_VPN -eq 1 ]]; then
    section "VPN (WireGuard)"
    install -d -m 700 /etc/wireguard
    if [[ ! -f /etc/wireguard/wg0.conf ]]; then
        (
            umask 077
            wg genkey | tee /etc/wireguard/server.key | wg pubkey > /etc/wireguard/server.pub
            cat > /etc/wireguard/wg0.conf <<EOL
# gerado por setup_server.sh $VERSION - peers são adicionados por gateway-vpn-add
[Interface]
Address = ${VPN_PREFIX3}.1/24
ListenPort = $VPN_PORT
PrivateKey = $(cat /etc/wireguard/server.key)
EOL
        )
    else
        info "wg0.conf já existe, chaves e clientes preservados."
    fi

    put /usr/local/sbin/gateway-vpn-add 750 <<'EOL'
#!/bin/bash
# Cria um cliente WireGuard: gateway-vpn-add NOME
set -e
source /etc/gateway.conf
NAME=${1:?uso: gateway-vpn-add NOME}
[[ $NAME =~ ^[A-Za-z0-9_-]+$ ]] || { echo "nome inválido (use letras, números, - e _)" >&2; exit 1; }
[[ "$ENABLE_VPN" == "1" ]] || { echo "VPN desativada" >&2; exit 1; }

DIR=/etc/wireguard/clients
install -d -m 700 "$DIR"
[[ ! -e "$DIR/$NAME.conf" ]] || { echo "cliente '$NAME' já existe" >&2; exit 1; }

PREFIX=${VPN_NET%.*}
for n in $(seq 2 254); do
    grep -q "AllowedIPs = $PREFIX.$n/32" /etc/wireguard/wg0.conf || break
done
IP="$PREFIX.$n"

umask 077
PRIV=$(wg genkey); PUB=$(wg pubkey <<<"$PRIV"); PSK=$(wg genpsk)

cat >> /etc/wireguard/wg0.conf <<EOF

# peer: $NAME
[Peer]
PublicKey = $PUB
PresharedKey = $PSK
AllowedIPs = $IP/32
EOF
wg set wg0 peer "$PUB" preshared-key <(echo "$PSK") allowed-ips "$IP/32" 2>/dev/null || true

if [[ "$ENABLE_DHCP" == "1" ]]; then DNS="$PREFIX.1"; else DNS="1.1.1.1"; fi
cat > "$DIR/$NAME.conf" <<EOF
[Interface]
PrivateKey = $PRIV
Address = $IP/32
DNS = $DNS

[Peer]
PublicKey = $(cat /etc/wireguard/server.pub)
PresharedKey = $PSK
Endpoint = $VPN_ENDPOINT:$VPN_PORT
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

echo "Cliente '$NAME' criado ($IP): $DIR/$NAME.conf"
if command -v qrencode >/dev/null; then qrencode -t ansiutf8 < "$DIR/$NAME.conf"; fi
EOL

    put /usr/local/sbin/gateway-vpn-del 750 <<'EOL'
#!/bin/bash
# Remove um cliente WireGuard: gateway-vpn-del NOME
set -e
NAME=${1:?uso: gateway-vpn-del NOME}
[[ $NAME =~ ^[A-Za-z0-9_-]+$ ]] || { echo "nome inválido" >&2; exit 1; }
CONF=/etc/wireguard/clients/$NAME.conf
[[ -f "$CONF" ]] || { echo "cliente '$NAME' não existe" >&2; exit 1; }
PUB=$(awk '/^PrivateKey/{print $3}' "$CONF" | wg pubkey)
wg set wg0 peer "$PUB" remove 2>/dev/null || true
sed -i "/^# peer: $NAME\$/,/^AllowedIPs/d" /etc/wireguard/wg0.conf
rm -f "$CONF"
echo "Cliente '$NAME' removido."
EOL
    info "endpoint dos clientes: $VPN_ENDPOINT:$VPN_PORT (ajuste VPN_ENDPOINT em $CONF se for IP privado)"
fi

# ------------------------------------------------------------------- adblock --
if [[ $ENABLE_ADBLOCK -eq 1 ]]; then
    section "Bloqueio de anúncios e rastreadores (DNS)"
    put /usr/local/sbin/gateway-update-blocklist 750 <<'EOL'
#!/bin/bash
# Atualiza /etc/dnsmasq.blocklist a partir de StevenBlack/hosts.
set -e
URL=https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
OUT=/etc/dnsmasq.blocklist
TMP=$(mktemp)
trap 'rm -f "$TMP" "$TMP.f"' EXIT
curl -fsSL --max-time 60 "$URL" -o "$TMP"
awk '$1=="0.0.0.0" && $2!="0.0.0.0" {print $1, $2}' "$TMP" > "$TMP.f"
if [[ $(wc -l < "$TMP.f") -lt 1000 ]]; then
    echo "lista suspeita (menos de 1000 entradas), mantendo a anterior." >&2
    exit 1
fi
install -m 644 "$TMP.f" "$OUT"
systemctl reload dnsmasq 2>/dev/null || true
echo "$(wc -l < "$OUT") domínios bloqueados."
EOL
    put /etc/systemd/system/gateway-update-blocklist.service <<'EOL'
[Unit]
Description=Atualiza a lista de bloqueio de anúncios do DNS
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/gateway-update-blocklist
EOL
    put /etc/systemd/system/gateway-update-blocklist.timer <<'EOL'
[Unit]
Description=Atualização semanal da lista de bloqueio de anúncios

[Timer]
OnCalendar=weekly
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOL
    /usr/local/sbin/gateway-update-blocklist || warn "não foi possível baixar a lista de bloqueio agora (o timer tentará de novo)."
fi

# ------------------------------------------------------- relatórios do squid --
if [[ $ENABLE_REPORTS -eq 1 ]]; then
    section "Relatórios do Squid (sarg + nginx)"
    install -d -m 755 /var/www/reports/squid

    put /usr/local/sbin/gateway-reports 755 <<'EOL'
#!/bin/bash
# Gera os relatórios HTML do Squid em /var/www/reports/squid
install -d -m 755 /var/www/reports/squid
sarg -l /var/log/squid/access.log -o /var/www/reports/squid >/dev/null 2>&1 || true
EOL
    MON_LINK=""
    if [[ $ENABLE_MONITORING -eq 1 ]]; then
        MON_LINK="<li><a href=\"http://$LAN_HOST:9090\">Prometheus (métricas do servidor)</a></li>"
    fi
    put /var/www/reports/index.html <<EOL
<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>$(hostname)</title></head>
<body style="font-family:sans-serif;max-width:40em;margin:2em auto">
<h1>$(hostname)</h1>
<ul>
<li><a href="/squid/">Relatórios de navegação (Squid)</a></li>
$MON_LINK
</ul>
</body></html>
EOL

    NGINX_LISTEN="    listen $LAN_HOST:8080;"
    if [[ $ENABLE_VPN -eq 1 ]]; then
        NGINX_LISTEN+=$'\n'"    listen ${VPN_PREFIX3}.1:8080;"
    fi
    put /etc/nginx/sites-available/gateway <<EOL
# gerado por setup_server.sh $VERSION - acessível apenas pela LAN/VPN
server {
$NGINX_LISTEN
    server_name _;
    server_tokens off;
    root /var/www/reports;
    index index.html;
}
EOL
    rm -f /etc/nginx/sites-enabled/default
    ln -sf /etc/nginx/sites-available/gateway /etc/nginx/sites-enabled/gateway
    nginx -t

    put /etc/systemd/system/gateway-reports.service <<'EOL'
[Unit]
Description=Gera os relatórios do Squid

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/gateway-reports
EOL
    put /etc/systemd/system/gateway-reports.timer <<'EOL'
[Unit]
Description=Relatórios diários do Squid

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOL
    /usr/local/sbin/gateway-reports
fi

# ------------------------------------------------------------- monitoramento --
if [[ $ENABLE_MONITORING -eq 1 ]]; then
    section "Monitoramento (Prometheus + node_exporter)"
    put /etc/default/prometheus-node-exporter <<'EOL'
# gerado por setup_server.sh: exporter acessível apenas localmente
ARGS="--web.listen-address=127.0.0.1:9100"
EOL
    put /etc/default/prometheus <<EOL
# gerado por setup_server.sh $VERSION: interface web apenas na LAN, retenção de 15 dias
ARGS="--web.listen-address=$LAN_HOST:9090 --storage.tsdb.retention.time=15d"
EOL
fi

# --------------------------------------------------------------- operação --
section "Ferramentas de operação"
put /usr/local/sbin/gateway-status 755 <<'EOL'
#!/bin/bash
# Resumo rápido do estado do gateway.
source /etc/gateway.conf

echo "== Serviços =="
for s in gateway squid dnsmasq chrony fail2ban ssh vnstat auditd nginx \
         prometheus prometheus-node-exporter wg-quick@wg0; do
    systemctl cat "$s.service" &>/dev/null || continue
    printf '  %-10s %s\n' "$s" "$(systemctl is-active "$s")"
done

echo; echo "== Interfaces =="
ip -br -4 addr show | sed 's/^/  /'

echo; echo "== Clientes DHCP =="
if [[ -s /var/lib/misc/dnsmasq.leases ]]; then
    awk '{printf "  %-16s %-18s %s\n", $3, $2, $4}' /var/lib/misc/dnsmasq.leases
else
    echo "  (nenhum)"
fi

if [[ "$ENABLE_VPN" == "1" ]]; then
    echo; echo "== VPN (wg0) =="
    wg show wg0 2>/dev/null | sed 's/^/  /' || echo "  indisponível"
fi

echo; echo "== Conexões rastreadas (NAT) =="
printf '  %s / %s\n' "$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo ?)" \
    "$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo ?)"

echo; echo "== Squid: últimas requisições =="
tail -n 5 /var/log/squid/access.log 2>/dev/null | sed 's/^/  /'

echo; echo "== fail2ban (sshd) =="
fail2ban-client status sshd 2>/dev/null | sed 's/^/  /' || echo "  indisponível"

echo; echo "== Tráfego ($WAN_IF) =="
vnstat -i "$WAN_IF" --oneline 2>/dev/null | awk -F';' '{print "  hoje: "$4"  mês: "$9}' || true
EOL

put /usr/local/sbin/gateway-backup 750 <<'EOL'
#!/bin/bash
# Backup das configurações do gateway (mantém os 8 mais recentes).
set -e
DEST=/var/backups/gateway
install -d -m 700 "$DEST"
tar -czf "$DEST/gateway-$(date +%F_%H%M).tar.gz" -C / --ignore-failed-read \
    etc/gateway.conf etc/squid etc/dnsmasq.d etc/chrony/conf.d \
    etc/fail2ban/jail.d etc/ssh/sshd_config.d etc/sysctl.d/99-gateway.conf \
    etc/systemd/system/gateway.service usr/local/sbin \
    etc/wireguard etc/nginx/sites-available/gateway etc/audit/rules.d \
    etc/default/prometheus etc/default/prometheus-node-exporter
ls -1t "$DEST"/gateway-*.tar.gz | tail -n +9 | xargs -r rm -f
EOL

put /etc/systemd/system/gateway-backup.service <<'EOL'
[Unit]
Description=Backup das configurações do gateway

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/gateway-backup
EOL
put /etc/systemd/system/gateway-backup.timer <<'EOL'
[Unit]
Description=Backup semanal das configurações do gateway

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
EOL

put /etc/logrotate.d/setup_server <<'EOL'
/var/log/setup_server.log {
    monthly
    rotate 6
    compress
    missingok
    notifempty
}
EOL

put /etc/apt/apt.conf.d/20auto-upgrades <<'EOL'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOL

put /etc/motd <<EOL

  $(hostname) - gateway/proxy  (WAN $WAN_IF / LAN $LAN_NET)
  Estado: gateway-status | Firewall: /etc/gateway.conf | Bloqueio: /etc/squid/bloqueio.txt
  Provisionado por setup_server.sh $VERSION em $(date +%F)

EOL

# ------------------------------------------------------------------- ativar --
section "Ativação dos serviços"
systemctl daemon-reload
systemctl enable --now gateway.service
SERVICES=(squid chrony fail2ban vnstat)
[[ $ENABLE_DHCP -eq 1 ]] && SERVICES+=(dnsmasq)
[[ $ENABLE_VPN -eq 1 ]] && SERVICES+=(wg-quick@wg0)
[[ $ENABLE_REPORTS -eq 1 ]] && SERVICES+=(nginx)
[[ $ENABLE_MONITORING -eq 1 ]] && SERVICES+=(prometheus-node-exporter prometheus)
for s in "${SERVICES[@]}"; do
    systemctl enable "$s" >/dev/null 2>&1
    systemctl restart "$s"
done
systemctl enable --now gateway-backup.timer
systemctl enable --now auditd >/dev/null 2>&1 || warn "auditd não pôde ser iniciado agora."
if [[ $ENABLE_ADBLOCK -eq 1 ]]; then systemctl enable --now gateway-update-blocklist.timer; fi
if [[ $ENABLE_REPORTS -eq 1 ]]; then systemctl enable --now gateway-reports.timer; fi

# -------------------------------------------------------------- verificação --
section "Verificação"
FAIL=0
for s in gateway "${SERVICES[@]}" auditd ssh; do
    if systemctl is-active --quiet "$s"; then
        info "$s: ativo"
    else
        warn "$s: INATIVO (journalctl -u $s)"
        FAIL=1
    fi
done
sleep 2
if curl -s -o /dev/null -m 15 -x http://127.0.0.1:3128 http://deb.debian.org/; then
    info "proxy: responde e alcança a internet"
else
    warn "proxy: teste falhou (veja /var/log/squid/cache.log)"
    FAIL=1
fi

# --------------------------------------------------------------- auditoria --
if command -v lynis >/dev/null; then
    section "Auditoria de hardening (lynis)"
    info "executando lynis (pode levar alguns minutos)..."
    lynis audit system --quick --no-colors --quiet >/dev/null 2>&1 || true
    LYNIS_IDX="$(awk -F= '/^hardening_index/{print $2}' /var/log/lynis-report.dat 2>/dev/null || true)"
    info "índice de hardening: ${LYNIS_IDX:-n/d}/100 (sugestões: grep suggestion /var/log/lynis-report.dat)"
fi

# ------------------------------------------------------------------ resumo --
section "Resumo"
cat <<EOL
  modo ........ $([[ $SINGLE_NIC -eq 1 ]] && echo proxy || echo gateway + proxy)
  WAN / LAN ... $WAN_IF / $LAN_IF ($LAN_NET)
  servidor .... $LAN_HOST
  proxy ....... $LAN_HOST:3128$([[ $TRANSPARENT -eq 1 ]] && echo ' + transparente (porta 80)')
  dhcp/dns .... $([[ $ENABLE_DHCP -eq 1 ]] && echo "ativo ($RANGE_START - $RANGE_END)" || echo desativado)
  ntp ......... $LAN_HOST
  ssh ......... $([[ $ALLOW_SSH_WAN -eq 1 ]] && echo 'WAN (rate limit) + LAN' || echo 'somente LAN'), fail2ban ativo
  vpn ......... $([[ $ENABLE_VPN -eq 1 ]] && echo "wireguard ${VPN_PREFIX3}.1, udp/$VPN_PORT, endpoint $VPN_ENDPOINT (gateway-vpn-add NOME)" || echo desativada)
  adblock dns . $([[ $ENABLE_ADBLOCK -eq 1 ]] && echo 'ativo (atualização semanal)' || echo desativado)
  relatórios .. $([[ $ENABLE_REPORTS -eq 1 ]] && echo "http://$LAN_HOST:8080" || echo desativado)
  monitoramento $([[ $ENABLE_MONITORING -eq 1 ]] && echo "http://$LAN_HOST:9090" || echo desativado)
  hardening ... sysctl, módulos, auditd, AppArmor, PAM, sudo, sshd, fail2ban, lynis
  backup ...... semanal em /var/backups/gateway
  comandos .... gateway-status | gateway-backup | gateway-vpn-add | systemctl restart gateway
  log ......... $LOG
EOL
if [[ $FAIL -eq 0 ]]; then info "concluído sem erros."; else warn "concluído com avisos, revise acima."; fi

if [[ $DO_REBOOT -eq 0 && $ASSUME_YES -eq 0 ]]; then
    read -r -p "Reiniciar agora para validar o boot? [s/N] " resp
    [[ "${resp,,}" == "s" ]] && DO_REBOOT=1
fi
if [[ $DO_REBOOT -eq 1 ]]; then
    info "reiniciando em 5s"
    sleep 5
    systemctl reboot
fi
exit "$FAIL"
