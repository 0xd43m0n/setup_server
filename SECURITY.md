# Política de segurança

## Reportando uma vulnerabilidade

Não abra uma issue pública para falhas de segurança. Use o recurso
**Security → Report a vulnerability** (aviso de segurança privado) deste repositório
no GitHub, descrevendo o problema e como reproduzi-lo.

## Escopo

O script altera firewall, SSH e serviços de rede do sistema. Antes de usar em produção:

- teste em uma VM e revise o conteúdo de `setup_server.sh`;
- não publique `/etc/gateway.conf`, `/etc/wireguard` nem os backups de `/var/backups/gateway`
  (contêm chaves);
- mantenha o servidor atualizado (o script habilita atualizações automáticas de segurança).
