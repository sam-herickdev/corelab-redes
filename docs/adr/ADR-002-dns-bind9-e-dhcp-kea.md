# ADR-002 — DNS Interno com BIND 9 e DHCPv4 com Kea Restrito à Rede Interna

**Data:** 2026-12-05  
**Autor:** Samuel Herick Rocha Batista Alves (IFCE Campus Acopiara)  
**Status:** Aceita e implementada

---

## Contexto
Na N1 e N2 Parte 1, a estação cliente Ubuntu usava IP estático (`192.168.100.20/24`) e resolução manual via `/etc/hosts`. Na especificação técnica da Parte Final, tornou-se necessário substituir essa dependência por um servidor DNS interno gerenciado e um servidor DHCPv4 com concessões e reservas, sem impactar a interface NAT nem a rede do host.

## Decisão
1. **DNS Interno com BIND 9.20 (`named.service`):**
   - Zona direta master `empresa.test` (`/etc/bind/zones/db.empresa.test`) com SOA, NS, MX e registros A (`ns1`, `site`, `mail`, `console`, `ubuntu`) e zona reversa `100.168.192.in-addr.arpa` (`/etc/bind/zones/db.192.168.100`) com PTRs.
   - Escuta restrita a `127.0.0.1` e `192.168.100.10`; `allow-query` e `allow-recursion` limitados a `localhost` e `192.168.100.0/24` (impedindo resolvedor aberto).
   - Toda edição pelo CoreLab (via agente local) incrementa automaticamente o serial SOA (`YYYYMMDDnn`), protege registros críticos (`SOA`, `NS`, `ns1 A`), valida com `named-checkzone` e `named-checkconf` antes do `rndc reload` e executa rollback automático se houver erro.
2. **DHCPv4 com Kea 2.6.3 (`kea-dhcp4-server.service`):**
   - Configuração em `/etc/kea/kea-dhcp4.conf` escutando **exclusivamente** na interface `enp0s8` (rede interna `lab`), sub-rede `192.168.100.0/24`, pool dinâmico `192.168.100.100–150`, reserva estática para o Ubuntu (`192.168.100.20`) e entrega de `domain-name-servers: 192.168.100.10` + `domain-name: empresa.test`.
   - **Sem opção `routers`:** o Debian não roteia a rede interna; não anunciar gateway evita quebra de conectividade ou rotas falsas no cliente.
   - Validação real no Debian 13 executada sob o usuário `_kea` (`runuser -u _kea -- /usr/sbin/kea-dhcp4 -t /etc/kea/kea-dhcp4.conf`), preservando dono/grupo `root:_kea` e modo `0640`, com backup/rollback automático.

## Alternativas Consideradas
- **`dnsmasq` (DNS + DHCP integrados):** mais simples, porém oferece menor separação de responsabilidades, menos transparência de zonas autoritativas SOA/NS/PTR e menor aderência aos comandos de validação (`named-checkzone`, `kea-dhcp4 -t`) adotados como padrão operacional no Debian 13.
- **`isc-dhcp-server` (legado):** descontinuado (EOL pela ISC) e substituído oficialmente pelo Kea no Debian 13.

## Consequências e Limites
- **Positivas:** arquitetura aderente ao padrão corporativo Linux (BIND 9 + Kea), validação sintática real antes de aplicar qualquer mudança e distinção clara entre reserva, concessão (`kea-leases4.csv`) e renovação.
- **Limites:** excluir uma reserva no Kea não revoga imediatamente um lease ativo no cliente (efeito ocorre na próxima renovação); alterações de arquivo de zona BIND 9 exigem que o formato do arquivo mantenha o bloco SOA parseável pelo agente.
