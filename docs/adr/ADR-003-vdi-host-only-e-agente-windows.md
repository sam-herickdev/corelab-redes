# ADR-003 — Laboratório Virtual (VDI) com Agente PowerShell 5.1 no Host Windows via Rede Host-Only

**Data:** 2026-12-06  
**Autor:** Samuel Herick Rocha Batista Alves (IFCE Campus Acopiara)  
**Status:** Aceita e implementada

---

## Contexto
O Incremento 3 (Laboratório Virtual sob Demanda — VDI) exige provisionamento automático de desktops virtuais sob demanda no VirtualBox do computador físico a partir do console rodando no Debian virtualizado, sem instalar VirtualBox dentro do Debian, respeitando as restrições de hardware do host (Intel Core i5-13420H, 16 GB RAM, SSD externo 1 TB) e sem Python instalado no host Windows.

## Decisão
1. **Agente VDI nativo em Windows PowerShell 5.1 (`vdi_agente/vdi_agente.ps1`):**
   - Usa exclusivamente recursos nativos do Windows (`System.Net.HttpListener`, `Get-CimInstance` e `VBoxManage.exe`), eliminando dependência de Python ou frameworks extras no host.
   - Autenticado por Bearer token comparado em tempo constante e restrito a `192.168.56.1:8780` (rede Host-Only dedicada).
2. **Canal dedicado via rede Host-Only (`192.168.56.0/24`):**
   - Adicionada terceira placa `enp0s9` (`192.168.56.10/24`) no Debian para comunicação exclusiva com o agente em `192.168.56.1:8780`, mantendo a rede interna `lab` (`192.168.100.0/24`) isolada do host.
3. **Proteção estrita e admissão transacional:**
   - O agente recusa qualquer operação fora do padrão `^VDI-LAB-[a-z0-9-]{3,40}$`, protegendo integralmente `BASE-LINUX-v1`, `Debian 13` e `Linux Ubuntu`.
   - A clonagem exige `BASE-LINUX-v1` desligada (`poweroff`), gera novo endereço MAC (`--macaddress1 auto`), conecta o clone à rede interna `lab` (`--nic1 intnet --intnet1 lab`), inicia em modo `headless` e limpa recursos parciais (`unregistervm --delete`) em caso de falha.
   - No backend Django, `api_vdi_criar` verifica idempotência, cota por usuário (`2`), limite global (`3`) e teto de RAM (`5120 MB`) dentro de `transaction.atomic()` antes de enfileirar a tarefa, com perfis dimensionados para o host de 16 GB (`leve`: 1 vCPU / 1536 MB; `padrao`: 2 vCPUs / 2560 MB).

## Alternativas Consideradas
- **Instalar Python/FastAPI no Windows host:** rejeitada para evitar instalação de runtimes adicionais no host e manter implantação imediata com PowerShell 5.1 nativo.
- **Executar VirtualBox/KVM aninhado dentro do Debian:** arquiteturalmente inadequado por sobrecarga de virtualização aninhada e inviável no orçamento de 16 GB de RAM.
- **Usar rede NAT/Bridge para alcançar o host:** rejeitada por misturar planos de controle e dados e expor o agente fora do canal isolado.

## Consequências e Limites
- **Positivas:** separação limpa entre console (Debian), executor/cotas (SQLite + worker) e hipervisor (host Windows), métricas reais do host físico separadas das métricas do Debian e reconciliação explícita banco × VirtualBox.
- **Limites:** o `HttpListener` em PowerShell 5.1 processa requisições de forma sequencial (durante uma clonagem completa de disco no SSD externo, que leva ~1–2 minutos, outras chamadas ao agente aguardam o término); um único host de 16 GB comprova o fluxo completo de provisionamento e acesso remoto, mas não capacidade para uma turma inteira simultânea.
