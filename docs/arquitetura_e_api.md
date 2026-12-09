# Arquitetura, Segurança, Modelo de Dados, Permissões e API

**Projeto:** CoreLab — Console Integrado de Serviços de Rede  
**Autor:** Samuel Herick Rocha Batista Alves — IFCE Campus Acopiara

---

## 1. Arquitetura em Camadas

O CoreLab separa claramente apresentação (frontend), controle/autorização/persistência (backend Django), execução assíncrona rastreável (executor de tarefas) e comunicação privilegiada com o sistema operacional e hipervisor (agentes autenticados + bibliotecas de protocolo).

```mermaid
flowchart TD
    UI["Frontend no Navegador Ubuntu<br/>Templates Django + console.css + console.js + Chart.js local"]
    WEB["Backend Django 5.2 + Gunicorn (HTTPS :8000)<br/>Middleware Sessao | Rate Limit | RBAC (@exige) | API JSON"]
    DB[("SQLite (/var/lib/console/db.sqlite3)<br/>Usuarios, Contas, Auditoria, Tarefas, Instancias VDI")]
    EXEC["Executor de Tarefas Persistente (painel/executor.py)<br/>Fila, Idempotencia, Anti-Concorrencia 409, Reconciliacao"]
    PROTO["Integracoes de Protocolo<br/>ftplib | smtplib | imaplib | paramiko | psutil | journalctl"]
    AGLOC["Micro-Agente Local (127.0.0.1:8765)<br/>Bearer Token | Allowlists | Backups & Rollback"]
    AGVDI["Agente VDI Windows (192.168.56.1:8780)<br/>Bearer Token | PowerShell 5.1 | VBoxManage.exe"]
    OS["Servicos no Debian 13.6<br/>Apache, vsftpd, Postfix, Dovecot, SSH, BIND 9, Kea, NetFlow"]
    VBOX["VirtualBox no Host Windows<br/>BASE-LINUX-v1 e clones VDI-LAB-*"]

    UI <-->|"HTTPS + Cookie Secure + CSRF"| WEB
    WEB <--> DB
    WEB --> EXEC
    EXEC <--> DB
    WEB --> PROTO
    EXEC --> AGLOC
    EXEC --> AGVDI
    PROTO --> OS
    AGLOC --> OS
    AGVDI --> VBOX
```

### Decisões Estruturais Principais
- **Gunicorn com 1 worker e 8 threads (`--workers 1 --threads 8`):** mantém histórico de métricas em memória consistente, compatível com o executor em thread daemon e rate limiter thread-safe sem exigir broker externo.
- **Recuperação independente do SSH e Apache:** o CoreLab roda diretamente no Gunicorn (HTTPS porta `8000`), sem depender do Apache, e controla o ciclo de vida de todos os serviços — incluindo `ssh` e `apache2` — por meio do `console-agente.service` em `127.0.0.1:8765`. Assim, parar o SSH pelo painel não bloqueia o canal usado para iniciá-lo novamente.
- **Execução sem `shell=True`:** todas as invocações externas (`systemctl`, `named-checkzone`, `named-checkconf`, `rndc`, `kea-dhcp4 -t`, `postconf`, `doveconf`, `sshd -t`, `nfdump`, `VBoxManage.exe`) utilizam listas fixas de argumentos e validação por allowlist.

---

## 2. Segurança Aplicada

| Camada | Controle Implementado | Referência no Código |
|---|---|---|
| **Transporte** | HTTPS/TLS no Gunicorn (`CONSOLE_HTTPS=1`), `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SECURE_HSTS_SECONDS`, `SECURE_CONTENT_TYPE_NOSNIFF=True`, `X_FRAME_OPTIONS="DENY"`. | `console/settings.py` |
| **Sessão** | Cookies `HttpOnly` e `SameSite=Lax`, expiração absoluta de **4 h** (`SESSAO_ABSOLUTA_SEGUNDOS=14400`) e por inatividade real de **30 min** (`SESSAO_INATIVIDADE_SEGUNDOS=1800`). Requisições de polling enviam `X-Console-Polling: 1` e **não** renovam a inatividade. Sessão expirada faz `logout` e retorna `401` (API) ou redireciona para `/login/?expirada=1` (páginas). | `painel/middleware.py`, `painel/static/painel/console.js` |
| **Login** | Senhas com PBKDF2-SHA256 + validadores Django; rate limiting thread-safe (`5` falhas por par `(ip, usuário)` ou `10` por IP na janela de 5 min → bloqueio de 5 min com HTTP `429` e mensagem genérica). | `painel/seguranca.py`, `painel/views.py` (`Entrar`) |
| **Autorização** | Verificação obrigatória no backend via `@exige(permissao=..., papeis=...)`; toda recusa retorna `403` e grava evento `negado` na auditoria. | `painel/permissoes.py` |
| **Auditoria** | Persistida em `RegistroAuditoria`, somente leitura na UI e no Django Admin (`has_add/change/delete_permission = False`), com sanitização recursiva que mascara `senha`, `password`, `token`, `secret`, `chave`, `key`, `corpo`, `body` e `passphrase`. *(Nota técnica: esta proteção impede edição/exclusão pela aplicação, mas não torna o banco inviolável contra acesso direto de administrador do sistema/SQLite.)* | `painel/auditoria.py`, `painel/admin.py` |
| **Segredos** | Chaves SSH, tokens dos agentes e senhas ficam em `/etc/console/` e `vdi_agente.env` (fora do Git e listados no `.gitignore`). | `.gitignore`, `config/*.example` |

---

## 3. Modelo de Dados (`painel/models.py`)

O banco SQLite (`/var/lib/console/db.sqlite3`) mantém 5 modelos de domínio (além das tabelas padrão de autenticação/sessão do Django), versionados pelas migrations `0001_initial`, `0002_auditoria_e_tarefas` e `0003_vdi_laboratorios`:

1. **`ContaAutorizada`:** vincula `usuario` (FK `User`) à `conta` (chave em `contas_email.json`, `unique_together`). Também declara as permissões customizadas `enviar_arquivo`, `enviar_email` e `alterar_hostname`.
2. **`AlteracaoHostname`:** registra `usuario`, `original`, `alterado_para`, `criado_em` e `restaurado_em`, garantindo restauração do hostname mesmo após reinício do console.
3. **`RegistroAuditoria`:** trilha persistente imutável pela UI contendo `criado_em`, `usuario`, `usuario_nome`, `perfil`, `recurso`, `acao`, `resultado`, `correlacao`, `ip_origem` e `detalhes` (`JSONField` sanitizado).
4. **`TarefaOperacional`:** fila e histórico persistente (`id` UUID, `criado_em`, `iniciado_em`, `finalizado_em`, `usuario`, `usuario_nome`, `perfil`, `servidor`, `servico`, `acao`, `parametros`, `estado` em `solicitada | em_execucao | concluida | falha | resultado_desconhecido`, `mensagem`, `resultado`, `chave_idempotencia`).
5. **`InstanciaVDI`:** catálogo de instâncias provisionadas (`id` UUID, `nome_vm` único `VDI-LAB-*`, `proprietario`, `proprietario_nome`, `imagem_base`, `perfil_nome`, `cpus`, `ram_mb`, `estado` em `solicitada | em_criacao | iniciando | disponivel | desligada | falha | em_exclusao`, `ip_acesso`, `porta_acesso=3389`, `protocolo_acesso="rdp"`, `erro_ultimo`, `chave_idempotencia`, `criado_em`, `atualizado_em`).

---

## 4. Matriz Oficial de Permissões

| Recurso / Operação | Administrador | Operador | Leitor |
|---|---|---|---|
| Consultar visão geral, métricas, serviços, HTTP, logs, DNS, DHCP, NetFlow e VDI | Sim | Sim | Sim |
| Consultar e baixar arquivos FTP; verificar integridade SHA-256 | Sim | Sim | Sim |
| Enviar arquivos via FTP | Sim | Sim | Não (`403`) |
| Ler mensagens IMAP (caixas de e-mail) | **Somente contas em `ContaAutorizada`** | **Somente contas em `ContaAutorizada`** | **Somente contas em `ContaAutorizada`** |
| Enviar e-mail via SMTP + salvar em Enviados | Sim (contas autorizadas) | Sim (contas autorizadas) | Não (`403`) |
| Consultar fila do Postfix e configurações atuais dos serviços | Sim | Sim | Sim |
| Operar ciclo de vida (`iniciar`/`parar`/`reiniciar`) de serviços (`apache2`, `vsftpd`, `postfix`, `dovecot`, `ssh`, `named`, `kea-dhcp4-server`, `console-nfcapd`, `console-softflowd`) | Sim | Sim | Não (`403`) |
| Alterar / restaurar configurações (`vsftpd`, `postfix`, `dovecot`, `ssh`, `DNS`, `DHCP`, `NetFlow`) | Sim | Não (`403`) | Não (`403`) |
| Alterar / restaurar hostname estático via SSH | Sim | Não (`403`) | Não (`403`) |
| Solicitar criação de instância VDI (sujeito a cota/RAM) | Sim | Sim | Não (`403`) |
| Iniciar / desligar / excluir instância VDI | Qualquer instância | **Apenas próprias instâncias** (`403` em terceiros) | Não (`403`) |
| Reconciliar VDI com VirtualBox | Sim | Não (`403`) | Não (`403`) |
| Consultar Auditoria (`/auditoria/`, `/api/auditoria/`) | **Global** (todos) | **Próprias ações** | Não (`403`) |
| Consultar Tarefas (`/api/tarefas/*`) | **Global** (todas) | **Próprias tarefas** | Não (`403`) |
| Gestão de Usuários (`/usuarios/`, `/api/usuarios/*`) | Sim | Não (`403`) | Não (`403`) |

---

## 5. Contrato da API REST (`painel/urls.py`)

Todas as rotas `/api/*` exigem sessão autenticada (retornam `401` JSON se expirada) e todas as rotas `POST` exigem cabeçalho `X-CSRFToken`. Operações assíncronas enfileiradas no executor retornam `202 Accepted` com `{tarefa}` (ou `409 Conflict` se já houver tarefa incompatível em andamento).

### 5.1 Monitoramento, Serviços e Tarefas
| Método | Rota | Perfil | Entrada / Parâmetros | Respostas |
|---|---|---|---|---|
| `GET` | `/api/visao-geral/` | Todos | Header opcional `X-Console-Polling: 1` | `200`, `401` |
| `GET` | `/api/http/testar/` | Todos | — | `200`, `401` |
| `GET` | `/api/operacoes/` | Todos | Header opcional `X-Console-Polling: 1` | `200`, `401` |
| `POST` | `/api/servicos/<servico>/acao/` | Admin, Operador | JSON `{acao, confirmado: true, chave_idempotencia?}` | `202`, `400`, `403`, `409` |
| `GET` | `/api/servicos/config/<servico>/` | Todos | `servico` em `vsftpd\|postfix\|dovecot\|ssh` | `200`, `400`, `502` |
| `POST` | `/api/servicos/config/<servico>/aplicar/` | Admin | JSON `{valor, confirmado: true}` | `202`, `400`, `403`, `409` |
| `POST` | `/api/servicos/config/<servico>/restaurar/` | Admin | JSON `{backup, confirmado: true}` | `202`, `400`, `403`, `409` |
| `GET` | `/api/tarefas/` | Admin, Operador | — | `200`, `403` |
| `GET` | `/api/tarefas/<uuid:tarefa_id>/` | Admin, Operador | UUID da tarefa | `200`, `403`, `404` |

### 5.2 FTP, E-mail, SSH e Logs
| Método | Rota | Perfil | Entrada / Parâmetros | Respostas |
|---|---|---|---|---|
| `GET` | `/api/arquivos/` | Todos | — | `200`, `502` |
| `POST` | `/api/arquivos/enviar/` | Admin, Operador | `multipart/form-data` (`arquivo`) | `200`, `400`, `403`, `502` |
| `GET` | `/api/arquivos/<nome>/integridade/` | Todos | Nome validado | `200`, `400`, `404`, `502` |
| `GET` | `/api/email/fila/` | Todos | — | `200`, `502` |
| `GET` | `/api/email/mensagens/` | Todos (conta autorizada) | `?conta=<k>&pasta=INBOX\|ENVIADOS` | `200`, `403`, `502` |
| `GET` | `/api/email/mensagem/` | Todos (conta autorizada) | `?conta=<k>&pasta=...&uid=<n>` | `200`, `403`, `404`, `502` |
| `POST` | `/api/email/enviar/` | Admin, Operador (conta autorizada) | Form `{conta, para, assunto, corpo, em_resposta?}` | `200`, `400`, `403`, `502` |
| `GET` | `/api/ssh/identificar/` | Todos | — | `200`, `502` |
| `GET` | `/api/ssh/hostname/` | Todos | — | `200`, `502` |
| `POST` | `/api/ssh/hostname/alterar/` | Admin | Form `{nome}` | `200`, `400`, `403`, `502` |
| `POST` | `/api/ssh/hostname/restaurar/` | Admin | — | `200`, `403`, `409`, `502` |
| `GET` | `/api/logs/` | Todos | `?servico=<k>&linhas=1..200&filtro=<txt>` | `200`, `400`, `502` |

### 5.3 Incrementos (DNS, DHCP, NetFlow e VDI)
| Método | Rota | Perfil | Entrada / Parâmetros | Respostas |
|---|---|---|---|---|
| `GET` | `/api/dns/` | Todos | — | `200`, `502` |
| `POST` | `/api/dns/registro/adicionar/` | Admin | JSON `{zona, nome, tipo, valor, prioridade?}` | `202`, `400`, `403`, `409` |
| `POST` | `/api/dns/registro/remover/` | Admin | JSON `{zona, nome, tipo, valor, confirmado: true}` | `202`, `400`, `403`, `409` |
| `POST` | `/api/dns/restaurar/` | Admin | JSON `{zona, backup, confirmado: true}` | `202`, `400`, `403`, `409` |
| `GET` | `/api/dhcp/` | Todos | — | `200`, `502` |
| `POST` | `/api/dhcp/reserva/adicionar/` | Admin | JSON `{hw_address, ip_address, hostname?}` | `202`, `400`, `403`, `409` |
| `POST` | `/api/dhcp/reserva/remover/` | Admin | JSON `{hw_address?, ip_address?, confirmado: true}` | `202`, `400`, `403`, `409` |
| `POST` | `/api/dhcp/restaurar/` | Admin | JSON `{backup, confirmado: true}` | `202`, `400`, `403`, `409` |
| `GET` | `/api/netflow/` | Todos | `?limite=10..200` | `200`, `502` |
| `POST` | `/api/netflow/config/aplicar/` | Admin | JSON `{versao, maxlife, limiar_mb}` | `202`, `400`, `403`, `409` |
| `POST` | `/api/netflow/config/restaurar/` | Admin | JSON `{backup, confirmado: true}` | `202`, `400`, `403`, `409` |
| `GET` | `/api/vdi/` | Todos | — | `200` (degrada graciosamente se agente offline) |
| `POST` | `/api/vdi/criar/` | Admin, Operador | JSON `{imagem_base, perfil, apelido?, chave_idempotencia?}` | `202`, `200` (idempotente), `400`, `403`, `409` |
| `POST` | `/api/vdi/<uuid:inst_id>/acao/` | Admin, Operador (dono) | JSON `{acao: iniciar\|desligar\|excluir, confirmado: true, forcar?}` | `202`, `400`, `403`, `404`, `409` |
| `POST` | `/api/vdi/reconciliar/` | Admin | — | `202`, `403`, `409` |

### 5.4 Governança (Auditoria e Usuários)
| Método | Rota | Perfil | Entrada / Parâmetros | Respostas |
|---|---|---|---|---|
| `GET` | `/api/auditoria/` | Admin (global), Operador (próprias) | `?usuario=&recurso=&acao=&resultado=&busca=&pagina=&por_pagina=` | `200`, `403` |
| `GET` | `/api/usuarios/` | Admin | — | `200`, `403` |
| `POST` | `/api/usuarios/criar/` | Admin | JSON `{username, senha, papel, contas_email[]}` | `201`, `400`, `403` |
| `POST` | `/api/usuarios/<int:uid>/atualizar/` | Admin | JSON `{papel, is_active, contas_email[], senha?}` | `200`, `400`, `403`, `404` |
