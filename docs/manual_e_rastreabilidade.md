# Manual Operacional e Matriz de Rastreabilidade

**Projeto:** CoreLab — Console Integrado de Serviços de Rede  
**Autor:** Samuel Herick Rocha Batista Alves — Engenharia de Software, IFCE Campus Acopiara

---

## 1. Manual Operacional do CoreLab

### 1.1 Acesso Inicial e Perfis
- **URL no navegador do Ubuntu:** `https://192.168.100.10:8000` (ou `https://console.empresa.test:8000` após migração para o DNS interno).
- **Certificado TLS:** o console utiliza certificado autoassinado gerado especificamente para a rede isolada `lab`. Na primeira visita no Firefox do Ubuntu, aceite o alerta de certificado autoassinado em *Avançado → Aceitar o risco e continuar*.
- **Perfis:**
  - **`administrador`:** acesso total (exceto leitura de caixas de e-mail não atribuídas em `ContaAutorizada`), gestão de usuários, auditoria global, edição/restauração de configurações, DNS, DHCP, NetFlow e reconciliação/gestão de todas as VMs VDI.
  - **`operador`:** consultas, upload FTP, envio de e-mail nas contas atribuídas, ciclo de vida (`iniciar`/`parar`/`reiniciar`) de serviços, criação/operação apenas das **próprias** instâncias VDI e consulta das **próprias** ações em Auditoria e Tarefas.
  - **`leitor`:** somente leitura em painéis, arquivos, logs e contas de e-mail atribuídas; recebe `403` em qualquer ação de escrita, Auditoria, Tarefas e Usuários.

### 1.2 Operação por Módulo
- **Visão geral (`/`):** exibe CPU, memória, disco (`/` e `/srv/portal/arquivos`), uptime, gráficos Chart.js (polling automático a cada 5 s sem renovar inatividade da sessão), estado dos serviços (incluindo DNS, DHCP e NetFlow) e operações recentes.
- **Serviços (`/servicos/`):** abas dedicadas para HTTP (Apache + teste sob demanda), FTP (`vsftpd`), E-mail (**Postfix** separado de **Dovecot**, com consulta à fila `postqueue -p`) e SSH (`OpenSSH`). Administradores e operadores podem iniciar/reiniciar/parar mediante confirmação explícita; administradores podem editar parâmetros validados (`max_clients`, `message_size_limit`, `mail_max_userip_connections`, `MaxAuthTries`) e restaurar backups datados.
- **Arquivos (`/arquivos/`):** envio de arquivos via `ftplib` real ao `vsftpd`, listagem, download e comparação cruzada de integridade SHA-256 (arquivo enviado × FTP × publicação Apache `/arquivos/`).
- **E-mail (`/email/`):** seleção de conta autorizada (`ContaAutorizada`), envio via SMTP (`:25`), leitura e resposta via IMAP (`:143`) e gravação na pasta Enviados com distinção entre falha SMTP e falha ao arquivar cópia.
- **Acesso SSH (`/ssh/`):** identificação por chave (`known_hosts` + `ForceCommand`) e alteração/restauração reversível do hostname estático do Debian.
- **DNS (`/dns/`):** ciclo de vida do BIND 9 (`named`), abas Zona Direta (`empresa.test`) e Zona Reversa (`100.168.192.in-addr.arpa`), exibição do serial SOA, inclusão/remoção validada de registros e restauração de backups.
- **DHCP (`/dhcp/`):** ciclo de vida do Kea (`kea-dhcp4-server`), resumo dos parâmetros da rede interna (`enp0s8`, sem gateway), listagem de concessões reais (`kea-leases4.csv`), inclusão/remoção de reservas por MAC e restauração de backups.
- **Fluxos NetFlow (`/fluxos/`):** estado e ciclo de vida de `console-nfcapd` e `console-softflowd`, KPIs, alertas de limiar, Top Talkers, Top Portas/Protocolos, Fluxos Recentes e edição/restauração de `/etc/console/netflow.env`.
- **Laboratórios VDI (`/vdi/`):** métricas reais do host físico Windows (`vdi_agente.ps1`), cotas/capacidade alocada, solicitação de nova instância a partir de `BASE-LINUX-v1`, acompanhamento dos 7 estados, acesso remoto RDP (`:3389` via Remmina/`xfreerdp` no Ubuntu), ações Iniciar/Desligar (ACPI)/Excluir e Reconciliar.
- **Logs técnicos (`/logs/`):** consulta sob demanda (1–200 linhas + filtro) a arquivos legíveis ou `journalctl`, com mascaramento básico de segredos.
- **Auditoria (`/auditoria/`) e Usuários (`/usuarios/`):** consulta paginada e filtrável da trilha imutável (global para Admin, próprias ações para Operador) e criação/edição de contas, perfis e caixas de e-mail pelo Admin.

### 1.3 Diagnóstico Rápido e Recuperação
- **Verificar serviços no Debian:** `sudo systemctl status console console-agente apache2 vsftpd postfix dovecot ssh named kea-dhcp4-server console-nfcapd console-softflowd --no-pager`
- **Testar saúde do micro-agente local:** `curl -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8765/saude`
- **Testar saúde do agente VDI (a partir do Debian):** `curl -H "Authorization: Bearer <TOKEN_VDI>" http://192.168.56.1:8780/saude`
- **Restaurar configuração quebrada:** utilize o seletor de backups na própria interface do CoreLab ou recupere manualmente a partir de `/var/backups/console-configs/<servico>/`.

### 1.4 Limites Conhecidos e Transparentes da Entrega
1. **Certificado TLS autoassinado:** adequado à rede isolada `lab`; não possui cadeia emitida por CA pública.
2. **Clonagem VDI no SSD externo:** a clonagem completa de disco (`VBoxManage clonevm`) leva cerca de **1 a 2 minutos** e, por usar `HttpListener` sequencial em PowerShell 5.1, ocupa o agente durante o clone.
3. **Orçamento físico de memória (16 GB RAM):** comporta o host Windows, Debian, Ubuntu cliente e instâncias VDI sob perfil Leve dentro do teto configurado (`5120 MB` / `3` instâncias), comprovando o fluxo completo, mas não a escala de uma turma inteira simultânea.
4. **Inviolabilidade da auditoria (Seção 7.3):** a interface e o Django Admin impedem qualquer edição ou exclusão de `RegistroAuditoria`, porém essa proteção na aplicação não impede alteração direta no arquivo SQLite por alguém com acesso `root` ao sistema operacional.

---

## 2. Matriz de Rastreabilidade (Seção 9)

| ID | Requisito (`PARTEFINALLAB.pdf`) | Componente no CoreLab | Validação / Evidência | Status |
|---|---|---|---|---|
| **RF-BASE-01** | Preservar base N1/N2 Parte 1 (HTTP, FTP+publicação/hash, SMTP/IMAP/Enviados, SSH hostname) | `painel/integracao/{servicos,ftp,correio,ssh,metricas,logs}.py`, `tools/verificar_console.py` | Serviços ativos no Debian 13.6 + correção Postfix + testes de aceitação | Implementado |
| **RF-SRV-01** | Ciclo de vida real (`iniciar`/`parar`/`reiniciar`) e recuperação independente de SSH/Apache | `deploy/console-agente.py`, `painel/integracao/agente.py`, `painel/templates/painel/servicos.html` | Execução via agente local `127.0.0.1:8765` com modal de confirmação e verificação pós-ação | Implementado |
| **RF-SRV-02** | Edição validada com backup e rollback (`vsftpd`, `postfix`, `dovecot`, `ssh` + fila Postfix) | `deploy/console-agente.py`, `painel/executor.py`, `/api/servicos/config/*`, `/api/email/fila/` | Validação com `postfix check`, `doveconf -n`, `sshd -t` + teste SSH real + rollback | Implementado |
| **RNF-SEG-01** | HTTPS, cookies seguros, expiração absoluta (4h) + inatividade (30m sem polling), rate limit 429 | `console/settings.py`, `painel/middleware.py`, `painel/seguranca.py`, `painel/views.py` (`Entrar`) | Gunicorn HTTPS `:8000`, `X-Console-Polling: 1`, bloqueio 429 após 5 falhas | Implementado |
| **RF-AUD-01** | Auditoria persistente imutável pela UI com sanitização e escopo por perfil | `painel/models.py` (`RegistroAuditoria`), `painel/auditoria.py`, `/auditoria/`, `/api/auditoria/` | Admin global, Operador próprias ações, Leitor `403`, sem senhas/corpos | Implementado |
| **RF-EXEC-01** | Executor de tarefas persistente com estados, idempotência, conflito 409 e reconciliação | `painel/models.py` (`TarefaOperacional`), `painel/executor.py`, `/api/tarefas/*` | Reconciliação ao iniciar `wsgi.py`, acompanhamento por UUID na UI | Implementado |
| **RF-USR-01** | Gestão de usuários e perfis exclusiva de administrador + e-mail restrito a `ContaAutorizada` | `painel/permissoes.py`, `/usuarios/`, `/api/usuarios/*`, `painel/templates/painel/usuarios.html` | Bloqueio de auto-desativação/auto-rebaixamento; admin só lê contas autorizadas | Implementado |
| **RF-DNS-01** | Incremento 1 — DNS interno BIND 9 (zona direta `empresa.test` e reversa PTR) | `deploy/bind9/*`, `deploy/console-agente.py`, `/dns/`, `/api/dns/*` | `named-checkzone`/`named-checkconf`, incremento de serial SOA, consulta no Ubuntu | Implementado |
| **RF-DHCP-01** | Incremento 2 — DHCPv4 Kea restrito a `enp0s8`, concessões e reservas por MAC | `deploy/kea/kea-dhcp4.conf`, `deploy/console-agente.py`, `/dhcp/`, `/api/dhcp/*` | `runuser -u _kea -- kea-dhcp4 -t`, reserva Ubuntu `.20`, migração/reversão documentada | Implementado |
| **RF-VDI-01** | Incremento 3 — Laboratório Virtual sob demanda (3 pts) com agente Windows via Host-Only | `vdi_agente/vdi_agente.ps1`, `painel/models.py` (`InstanciaVDI`), `painel/integracao/vdi.py`, `/vdi/`, `/api/vdi/*` | Parser PS 5.1 (0 erros), prefixo `VDI-LAB-`, 7 estados, cotas transacionais, reconciliação | Implementado |
| **RF-EXT-01** | Incremento 4 — Serviço exclusivo Opção 25 (Coletor NetFlow `softflowd`+`nfcapd`/`nfdump`) | `deploy/netflow/*`, `deploy/console-agente.py`, `/fluxos/`, `/api/netflow/*`, `docs/experimento_netflow.md` | Experimento real 2026-12-08 (106 fluxos / 31,8 MB / <10 MB RAM) | Implementado |
| **RNF-UI-01** | Interface CoreLab acessível, 100% local (sem CDN), Tema Claro/Escuro e menu retrátil | `painel/static/painel/{console.css,console.js}`, `painel/templates/painel/{base,login,visao_geral}.html` | Zero cores hardcoded fora do `:root`, Chart.js adaptativo, logo IF + CoreLab | Implementado |
| **RNF-DOC-01** | Documentação de Engenharia de Software (README, Infra, Arquitetura/API, 4 ADRs, Experimento, Manual) e Git | `README.md`, `docs/*.md`, `docs/adr/ADR-001..004.md`, `.gitignore`, `.gitattributes` | Histórico Git limpo na branch `main`, zero segredos versionados | Implementado |
