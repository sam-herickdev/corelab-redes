# ADR-004 — Escolha do Serviço Adicional Exclusivo: Coletor de Fluxos NetFlow (Opção 25)

**Data:** 2026-12-06  
**Autor:** Samuel Herick Rocha Batista Alves (IFCE Campus Acopiara)  
**Status:** Aceita e implementada

---

## Contexto
A Seção 8.4 da `PARTEFINALLAB.pdf` exige a escolha e integração de um serviço de rede adicional exclusivo na turma, acompanhado de interface no console, configuração validada, auditoria e experimento técnico com hipótese, carga controlada, métricas, comparação e limites observados.

## Decisão
Adotar a **Opção 25 — Coletor de Fluxos de Rede (NetFlow/IPFIX)** utilizando **`softflowd`** (exportador escutando exclusivamente na interface interna `enp0s8`) + **`nfcapd` / `nfdump`** (coletor em `192.168.100.10:2055/UDP`, rotação de 60 s em `/var/cache/nfdump`), gerenciados pelo CoreLab na rota `/fluxos/` (`console-nfcapd.service` e `console-softflowd.service`).

## Alternativas Consideradas
- **Proxy de navegação (Squid — Opção 10):** exigiria tráfego externo ou simulação de sites HTTP adicionais e maior consumo de memória de cache.
- **Armazenamento distribuído (Ceph — Opção 2) ou Roteamento dinâmico (FRR — Opção 15):** exigiriam múltiplas VMs adicionais, competindo diretamente com a RAM necessária para demonstrar o Laboratório Virtual (VDI) no host de 16 GB.
- **Telefonia IP / Streaming (Opções 21/22):** menor sinergia com observabilidade operacional de infraestrutura de rede corporativa.

## Consequências e Limites
- **Positivas:** consumo mínimo de recursos no Debian (< 10 MB de RAM somando `nfcapd` e `softflowd` e ~0,0% CPU em repouso), zero necessidade de VMs extras, integração direta com o tráfego real da rede `lab` (HTTP, FTP, SMTP, IMAP, SSH, DNS, DHCP, RDP) e experimento quantitativo claro comparando fluxos longos de alto volume vs. rajadas de conexões curtas.
- **Limites:** a rotação padrão de 60 s do `nfcapd` introduz atraso de até 1 minuto para que novos fluxos apareçam consolidados no `nfdump`; o armazenamento contínuo em `/var/cache/nfdump` exige política de retenção em produção; foi necessário adaptar o parser do agente para suportar o cabeçalho CSV do `nfdump 1.7.x` presente no Debian 13 (`firstSeen,duration,proto,srcAddr,...`).
