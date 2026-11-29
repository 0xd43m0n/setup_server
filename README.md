# setup_server

Script de provisionamento que transforma um **Debian/Ubuntu recém-instalado** em
um servidor **gateway + proxy** com VPN, DNS/DHCP, monitoramento e hardening.
Rode uma vez, como root, e o servidor sai pronto.

```bash
su -
apt install -y git
git clone <url-deste-repositorio> && cd setup_server
./setup_server.sh --help
./setup_server.sh                # detecta interfaces e rede automaticamente
```

> **Teste primeiro em uma VM com duas placas de rede.** O script altera firewall,
> rede e serviços do sistema.

## O que é entregue

| Área | Tecnologia | Detalhes |
|------|------------|----------|
| Gateway | iptables / ip6tables | NAT LAN→WAN, política DROP, anti-spoofing, filtro de pacotes malformados, log de descartes; persistente via `gateway.service` |
| Proxy | Squid | porta 3128, ACLs de portas seguras, lista de bloqueio por regex, modo transparente opcional |
| DHCP + DNS | dnsmasq | faixa `.100–.199` da LAN, anuncia gateway, DNS e NTP |
| Anúncios | dnsmasq + StevenBlack/hosts | lista atualizada semanalmente (systemd timer) |
| VPN | WireGuard | `wg0` em `10.8.0.0/24`, udp/51820, clientes via `gateway-vpn-add` (com QR code) |
| NTP | chrony | sincroniza e serve a LAN |
| Relatórios | sarg + nginx | relatórios de navegação em `http://<servidor>:8080` (só LAN/VPN) |
| Monitoramento | Prometheus + node_exporter | `http://<servidor>:9090` (só LAN); exporter apenas em localhost |
| Operação | `gateway-status`, vnstat, backup semanal, logrotate, MOTD | |
| Diagnóstico | htop, iftop, tcpdump, mtr, dig, conntrack, ncdu, tmux | |

### Hardening

- **Kernel (sysctl):** `rp_filter`, syncookies, sem redirects/source-route, `kptr_restrict`,
  `dmesg_restrict`, `ptrace_scope`, BPF restrito, proteção de links/FIFOs, ASLR
- **Módulos:** dccp, sctp, rds, tipc, cramfs, freevxfs, hfs, hfsplus, jffs2 desativados
- **SSH:** limites de tentativas/sessões, sem forwarding de agente/X11, banner, log verboso;
  opção `--ssh-keys-only` (só aplica se já houver chave autorizada)
- **fail2ban:** jail `sshd` + `recidive` (reincidentes banidos por 1 semana)
- **Auditoria:** auditd com regras para contas, sudo, ssh, firewall e módulos; AppArmor; lynis
- **Sistema:** sem core dumps, journal persistente limitado, umask 027, política de senhas
  (pwquality), sudo com pty e log, `/dev/shm` noexec, serviços desnecessários desativados
- **Atualizações:** unattended-upgrades (segurança)
- Ao final o script roda o **lynis** e mostra o índice de hardening

## Opções

| Opção | Descrição |
|-------|-----------|
| `--wan-if IF` / `--lan-if IF` | interfaces (padrão: detectadas) |
| `--lan-ip IP/PREFIXO` | IP do servidor na LAN, se a NIC ainda não tiver (padrão `192.168.0.1/24`) |
| `--hostname NOME` / `--timezone TZ` | hostname e fuso (padrão `America/Sao_Paulo`) |
| `--cache-mgr CONTATO` | contato exibido nas páginas de erro do Squid |
| `--no-dhcp` | sem dnsmasq (desativa também o bloqueio de anúncios) |
| `--transparent` | redireciona HTTP da LAN para o Squid |
| `--no-wan-ssh` | SSH só pela LAN (padrão: também pela WAN, com rate limit) |
| `--ssh-keys-only` | desativa login SSH por senha |
| `--no-vpn`, `--vpn-endpoint HOST` | sem WireGuard / IP ou DNS público usado nos clientes |
| `--no-adblock`, `--no-reports`, `--no-monitoring` | desativam cada módulo |
| `-y`, `--reboot` | sem perguntas / reiniciar ao final |

Com apenas uma placa de rede o script entra em modo proxy (sem NAT, DHCP nem VPN).

## Dia a dia

```bash
gateway-status                                   # visão geral
gateway-vpn-add celular                          # novo cliente VPN (mostra QR code)
gateway-vpn-del celular                          # remove cliente VPN
echo 'exemplo\.com' >> /etc/squid/bloqueio.txt && systemctl reload squid
vim /etc/gateway.conf && systemctl restart gateway
gateway-update-blocklist                         # atualiza a lista de anúncios agora
gateway-backup                                   # backup manual (semanal automático)
```

Se o servidor estiver atrás de outro roteador (IP da WAN privado), defina
`VPN_ENDPOINT` em `/etc/gateway.conf` com o IP/DNS público e libere udp/51820 no roteador.

## Arquivos e logs

| Caminho | Conteúdo |
|---------|----------|
| `/etc/gateway.conf` | parâmetros lidos pelo firewall e pelas ferramentas |
| `/usr/local/sbin/gateway*` | firewall e comandos de operação |
| `/var/log/setup_server.log` | log da instalação |
| `/var/backups/gateway/` | backups das configurações (inclui chaves WireGuard, modo 700) |

Arquivos do sistema alterados pelo script são preservados com o sufixo `.orig`.
O script pode ser executado novamente com segurança.

## Segurança do repositório

Este repositório não contém credenciais, chaves ou dados pessoais. Chaves do WireGuard
são geradas no próprio servidor durante a instalação e nunca fazem parte do código.
Veja [SECURITY.md](SECURITY.md) para reportar vulnerabilidades.

## Licença

[MIT](LICENSE)
