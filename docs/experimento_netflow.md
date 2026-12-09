# Serviço Adicional Exclusivo (Opção 25) — Registro e Experimento NetFlow

**Projeto:** CoreLab — Console Integrado de Serviços de Rede  
**Autor:** Samuel Herick Rocha Batista Alves — Engenharia de Software, IFCE Campus Acopiara

---

## 1. Registro Formal do Serviço Exclusivo (Seção 8.4)

| Campo | Detalhamento |
|---|---|
| **Responsável** | Samuel Herick Rocha Batista Alves |
| **Categoria** | **Opção 25 — Coletor de fluxos de rede (NetFlow / IPFIX)** |
| **Software** | `softflowd` (exportador na interface `enp0s8`) + `nfdump` / `nfcapd` (coletor UDP/2055 em `192.168.100.10`) integrados ao CoreLab |
| **Problema empresarial resolvido** | Permite identificar em tempo quase real quais hosts (Top Talkers), protocolos e portas concentram o tráfego da rede interna e detectar automaticamente emissores acima de um limiar configurável em MB, sem armazenar payload nem exigir inspeção profunda pesada. |
| **Operações no Console (`/fluxos/`)** | Consulta de estado de `console-nfcapd` e `console-softflowd`; iniciar/parar/reiniciar com confirmação explícita; KPIs globais (fluxos, pacotes, bytes, alertas); tabelas de Top Talkers, Top Portas/Protocolos e Fluxos Recentes (limite 10–200); edição validada de versão NetFlow (`5`/`9`), `maxlife` (`15–600 s`) e `limiar_mb` (`1–10000 MB`) em `/etc/console/netflow.env` com backup/restauração e rollback automático; logs via `journalctl` e auditoria persistente. |
| **Recursos necessários** | Pacotes `nfdump` e `softflowd` no Debian 13.6; porta `2055/UDP` em `192.168.100.10`; diretório `/var/cache/nfdump`; consumo observado < 10 MB de RAM. |

---

## 2. Experimento Técnico Controlado (Seção 8.5)

**Data de execução:** 2026-12-08  
**Ambiente:** rede interna isolada `lab` (`enp0s8`), entre a estação cliente **Ubuntu** (`192.168.100.20`) e o servidor **Debian 13.6** (`192.168.100.10`), com `softflowd` exportando NetFlow v9 para `nfcapd` em `192.168.100.10:2055/UDP` (rotação de 60 s).

### 2.1 Hipótese
> Fluxos longos de transferência de arquivos concentram quase todo o volume de bytes em pouquíssimos registros, enquanto rajadas de conexões curtas dominam a quantidade de registros na tabela de fluxos com volume mínimo — devendo o par `softflowd` + `nfcapd` sustentar ambos os perfis simultaneamente com baixo consumo de CPU e RAM no servidor.

### 2.2 Metodologia e Carga Controlada
Dentro de uma mesma janela de captura de **51 segundos** (`21:49:17` a `21:50:08`), foram aplicados dois perfis de carga conhecidos a partir do cliente Ubuntu contra o servidor Apache do Debian:
- **Cenário A (transferência pesada):** 3 downloads HTTP sequenciais de um arquivo binário de 10 MB (`teste10m.bin`).
- **Cenário B (rajada de conexões curtas):** 50 requisições HTTP curtas (`curl`) para a página inicial do Apache (`http://site.empresa.test/`).

### 2.3 Resultados Medidos

| Cenário / Perfil | Fluxos Registrados | % dos Fluxos | Pacotes | Volume (Bytes) | % dos Bytes | Média por Pacote |
|---|---:|---:|---:|---:|---:|---:|
| **Cenário A** — 3 downloads de 10 MB (portas de retorno `37230`, `37218`, `37238`) | **3** | **2,7%** | **552** | **31,8 MB** | **99,6%** | ~55–58 KB/pacote |
| **Cenário B** — 50 requisições HTTP curtas (porta destino `80`) | **53** | **50,0%** | **818** *(52,1%)* | **47,5 KB** | **0,1%** | 58 bytes/pacote |
| **Totais consolidados da janela (51 s)** | **106** | **100%** | **1.570** | **31,8 MB** | **100%** | — |

*(Os demais fluxos da janela correspondem ao tráfego de controle/polling normal do laboratório na rede `lab`.)*

#### Desempenho do Coletor e Consumo de Recursos no Debian 13.6
- **Processamento do `nfdump`:** conclusão da leitura e agregação da janela em **0,1525 s** (**695,5 fluxos/s**).
- **`nfcapd` (`console-nfcapd.service`):** **0,0% CPU** | **4,6 MB RAM** (`4692 KB`, `0,2%` da memória do servidor).
- **`softflowd` (`console-softflowd.service`):** **0,0% CPU** | **4,9 MB RAM** (`4952 KB`, `0,2%` da memória do servidor).
- **Consumo combinado:** **< 10 MB de RAM** e impacto desprezível de CPU.

### 2.4 Análise e Limites Observados
1. **Confirmação da hipótese:** apenas **3 fluxos (2,7%)** do Cenário A foram responsáveis por **99,6% do volume total (31,8 MB)**, enquanto o Cenário B gerou **50,0% dos registros de fluxo (53)** com apenas **0,1% dos bytes (47,5 KB)**. Ambos os perfis foram capturados integralmente com consumo total inferior a 10 MB de RAM.
2. **Latência de consolidação (rotação de 60 s):** como o `nfcapd` rotaciona os arquivos em `/var/cache/nfdump` a cada 60 segundos (`-t 60`), um fluxo recém-gerado pode levar até 1 minuto para aparecer consolidado na interface `/fluxos/`.
3. **Retenção em disco:** em operação contínua de longo prazo, o diretório `/var/cache/nfdump` cresce continuamente e exige política de expiração (ex.: `nfexpire` ou cron de limpeza periódica).
4. **Compatibilidade de versão do `nfdump`:** no Debian 13.6, o `nfdump 1.7.x` emite cabeçalho CSV `firstSeen,duration,proto,srcAddr,srcPort,dstAddr,dstPort,packets,bytes,flows` com protocolos numéricos (`6`, `17`, `1`), diferente do cabeçalho legado `ts,td,pr,sa,...` do `nfdump 1.6`. O parser de `deploy/console-agente.py` foi adaptado para suportar ambos os formatos e traduzir `6 → TCP`, `17 → UDP`, `1 → ICMP` e `58 → ICMPv6`.
