# CoreLab — Console Integrado de Serviços de Rede

**Autor:** Samuel Herick Rocha Batista Alves  
**Curso:** Engenharia de Software (4º semestre) — IFCE Campus Acopiara  
**Disciplina:** Redes de Computadores II — Projeto Final (N2)

---

## 1. Visão Geral e Evolução do Projeto

O **CoreLab** é um console web centralizado desenvolvido em **Django 5.2 LTS** para administrar, monitorar, auditar e evoluir os serviços de rede de um servidor **Debian 13.6** a partir de uma estação cliente **Ubuntu Desktop**, em ambiente virtualizado isolado no VirtualBox.

O projeto foi construído de forma incremental, preservando todas as entregas do semestre:

1. **N1 — Infraestrutura de Servidores:** rede interna isolada `lab` (`192.168.100.0/24`), Apache HTTP, vsftpd (FTP passivo integrado à publicação HTTP sem cópia manual), Postfix (SMTP interno), Dovecot (IMAP 2.4 com Maildir e Enviados no servidor) e OpenSSH (autenticação por chave e restrição de usuários).
2. **N2 · Parte 1 — Console Integrado:** aplicação web Django com autenticação, perfis (`administrador`, `operador`, `leitor`), coleta periódica de métricas reais (CPU, memória, disco, uptime, latência HTTP), gráficos locais (Chart.js sem CDN), upload/download/integridade SHA-256 via FTP, envio/leitura/resposta de e-mail (SMTP/IMAP), alteração reversível de hostname por SSH com `ForceCommand` e consulta de logs técnicos.
3. **N2 · Parte Final (CoreLab):**
   - **Segurança endurecida:** HTTPS/TLS no Gunicorn, cookies `HttpOnly`/`Secure`/`SameSite=Lax`, CSRF, `X-Frame-Options: DENY`, expiração absoluta (4 h) + inatividade real (30 min sem renovação por polling), rate limiting no login (HTTP 429) e acesso a caixas de e-mail estritamente limitado às contas atribuídas (inclusive para administradores).
   - **Governança e Execução Confiável:** trilha de **Auditoria Persistente** imutável pela UI, **Executor de Tarefas Persistente** no SQLite com fila, idempotência, prevenção de concorrência (HTTP 409) e reconciliação pós-reinício, e módulo de **Gestão de Usuários**.
   - **Serviços Base Ampliados + Agente Local Independente:** micro-agente local (`127.0.0.1:8765`, autenticado por Bearer token, independente de SSH e Apache) para ciclo de vida (`iniciar`/`parar`/`reiniciar`) e edição validada com backup e rollback automático de `vsftpd`, `postfix`, `dovecot` e `ssh` (`20-console-params.conf`).
   - **Incremento 1 — DNS Interno Gerenciado (BIND 9.20):** zona direta `empresa.test` (SOA/NS/A/CNAME/MX/TXT) e zona reversa `100.168.192.in-addr.arpa` (PTR), incremento automático de serial SOA, validação `named-checkzone`/`named-checkconf` e restauração de backups.
   - **Incremento 2 — DHCPv4 Gerenciado (Kea 2.6.3):** escuta exclusiva na interface interna `enp0s8`, pool dinâmico `192.168.100.100–150`, reservas por MAC, listagem de concessões reais (`kea-leases4.csv`), validação via `runuser -u _kea -- kea-dhcp4 -t` e rollback automático.
   - **Incremento 3 — Laboratórios Virtuais sob Demanda / VDI:** agente nativo Windows PowerShell 5.1 (`vdi_agente.ps1`) na rede Host-Only (`192.168.56.1:8780`) acionando `VBoxManage.exe` para clonar `BASE-LINUX-v1` com prefixo protegido `VDI-LAB-` e novo MAC, com reserva transacional de cotas/RAM, 7 estados oficiais e reconciliação.
   - **Incremento 4 — Serviço Exclusivo (Opção 25 — Coletor de Fluxos NetFlow):** `softflowd` na `enp0s8` + `nfcapd`/`nfdump` em `192.168.100.10:2055/UDP`, com Top Talkers, Top Portas/Protocolos, fluxos recentes, alertas por limiar em MB e configuração versionada com rollback.
   - **Interface CoreLab:** identidade visual própria (logo geométrica do IF + wordmark CoreLab), paleta Laranja Queimado + Carvão, alternância Tema Claro/Escuro (Sol/Lua) com gráficos adaptativos e menu lateral retrátil animado — 100% local, sem CDN.

---

## 2. Estrutura do Repositório

```text
console-n2/
├── bin/
│   └── manage                      # Wrapper do manage.py carregando /etc/console/console.env
├── config/
│   ├── agente.env.example          # Variáveis do micro-agente local (sem segredos)
│   ├── console.env.example         # Variáveis do CoreLab Django/Gunicorn (sem segredos)
│   ├── console.service             # Unidade systemd do console web
│   └── contas_email.example.json   # Modelo de contas de e-mail de teste
├── console/
│   ├── settings.py                 # Configurações via variáveis de ambiente
│   ├── urls.py                     # Roteamento raiz
│   └── wsgi.py                     # WSGI iniciando coletor de métricas e executor de tarefas
├── deploy/
│   ├── bind9/                      # named.conf.options, named.conf.local, db.empresa.test, db.192.168.100
│   ├── kea/                        # kea-dhcp4.conf (somente enp0s8, sem gateway)
│   ├── netflow/                    # netflow.env.example, console-nfcapd.service, console-softflowd.service
│   ├── console-agente.py           # Micro-agente privilegiado local (127.0.0.1:8765)
│   ├── console-agente.service      # Unidade systemd do micro-agente local
│   ├── console-gateway             # ForceCommand da conta técnica SSH (consolesvc)
│   ├── console-hostname            # Wrapper root validado para hostnamectl
│   ├── sshd-console.conf           # Drop-in 10-console.conf (AllowUsers + Match User consolesvc)
│   └── sudoers-console             # Sudo mínimo para consolesvc
├── docs/                           # Documentação técnica de Engenharia de Software
├── painel/
│   ├── integracao/                 # agente.py, correio.py, erros.py, ftp.py, logs.py, metricas.py, operacoes.py, servicos.py, ssh.py, vdi.py
│   ├── management/commands/        # criar_perfis.py, criar_usuario.py
│   ├── migrations/                 # 0001_initial.py, 0002_auditoria_e_tarefas.py, 0003_vdi_laboratorios.py
│   ├── static/painel/              # console.css, console.js, vendor/chart.umd.js
│   ├── templates/painel/           # 15 templates HTML (base, login, 403 e 12 módulos)
│   ├── admin.py                    # Registro somente leitura de auditoria, tarefas e VDI
│   ├── auditoria.py                # Serviço de auditoria com sanitização recursiva
│   ├── executor.py                 # Executor persistente no banco com fila e reconciliação
│   ├── middleware.py               # ControleSessaoMiddleware (absoluta + inatividade real)
│   ├── models.py                   # ContaAutorizada, AlteracaoHostname, RegistroAuditoria, TarefaOperacional, InstanciaVDI
│   ├── permissoes.py               # Papéis, @exige(permissao, papeis) e auditoria de recusas
│   ├── seguranca.py                # Rate limiting thread-safe no login
│   ├── urls.py                     # Rotas HTML e API JSON
│   └── views.py                    # Controladores de páginas e endpoints REST
├── tools/
│   └── verificar_console.py        # Verificação automatizada da base (aceitação Parte 1)
├── vdi_agente/
│   ├── vdi_agente.env.example      # Configuração do agente VDI Windows (sem segredos)
│   └── vdi_agente.ps1              # Agente HTTP nativo PowerShell 5.1 para VirtualBox
├── manage.py
├── requirements.txt                # Dependências Python fixadas (Django 5.2.18, gunicorn, paramiko, psutil, whitenoise)
└── README.md
```

---

## 3. Implantação Reproduzível a Partir de Clone Limpo

### 3.1 Pré-requisitos no Debian 13.6 (como `root` ou `sudo`)

```bash
sudo apt update
sudo apt install -y python3 python3-venv git openssl bind9 bind9-utils kea-dhcp4-server nfdump softflowd
```

### 3.2 Preparar diretórios, código e ambiente virtual

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin console
sudo usermod -aG adm,systemd-journal console
sudo mkdir -p /opt/console /etc/console/ssh /var/lib/console /var/backups/console-configs
sudo chown console:console /var/lib/console
sudo chmod 750 /var/lib/console

git clone <URL_DO_REPOSITORIO> /opt/console/app
python3 -m venv /opt/console/venv
/opt/console/venv/bin/pip install -r /opt/console/app/requirements.txt
```

### 3.3 Configurar variáveis de ambiente, TLS e segredos locais (fora do Git)

```bash
sudo cp /opt/console/app/config/console.env.example /etc/console/console.env
sudo cp /opt/console/app/config/contas_email.example.json /etc/console/contas_email.json
sudo cp /opt/console/app/config/agente.env.example /etc/console/agente.env
sudo chown root:console /etc/console/console.env /etc/console/contas_email.json
sudo chmod 640 /etc/console/console.env /etc/console/contas_email.json
sudo chmod 600 /etc/console/agente.env

# Gerar certificado TLS autoassinado para o console (HTTPS na porta 8000)
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout /etc/console/console.key -out /etc/console/console.crt \
  -subj "/CN=console.empresa.test" \
  -addext "subjectAltName=DNS:console.empresa.test,IP:192.168.100.10"
sudo chown root:console /etc/console/console.key /etc/console/console.crt
sudo chmod 640 /etc/console/console.key /etc/console/console.crt
```

Preencha em `/etc/console/console.env` os valores reais do ambiente (`CONSOLE_SECRET_KEY`, `CONSOLE_FTP_PASSWORD`, `CONSOLE_AGENTE_TOKEN`, `CONSOLE_VDI_TOKEN`, `CONSOLE_HTTPS=1`) e o mesmo token em `/etc/console/agente.env` (`AGENTE_TOKEN`).

### 3.4 Banco de dados, perfis, usuários e estáticos

```bash
sudo -u console /opt/console/app/bin/manage migrate
sudo -u console /opt/console/app/bin/manage criar_perfis
sudo -u console /opt/console/app/bin/manage collectstatic --noinput
sudo -u console /opt/console/app/bin/manage criar_usuario administrador administrador --contas aluno,suporte
sudo -u console /opt/console/app/bin/manage criar_usuario operador1 operador --contas aluno
sudo -u console /opt/console/app/bin/manage criar_usuario leitor1 leitor --contas suporte
```

### 3.5 Serviços no Debian (`console`, `console-agente`, BIND 9, Kea, NetFlow)

```bash
# Micro-agente local privilegiado (127.0.0.1:8765)
sudo install -m 750 /opt/console/app/deploy/console-agente.py /usr/local/sbin/console-agente.py
sudo cp /opt/console/app/deploy/console-agente.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now console-agente

# Console web (ajustar ExecStart com --certfile /etc/console/console.crt --keyfile /etc/console/console.key)
sudo cp /opt/console/app/config/console.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now console

# BIND 9
sudo mkdir -p /etc/bind/zones
sudo cp /opt/console/app/deploy/bind9/named.conf.options /etc/bind/
sudo cp /opt/console/app/deploy/bind9/named.conf.local /etc/bind/
sudo cp /opt/console/app/deploy/bind9/db.empresa.test /etc/bind/zones/
sudo cp /opt/console/app/deploy/bind9/db.192.168.100 /etc/bind/zones/
sudo named-checkconf && sudo named-checkzone empresa.test /etc/bind/zones/db.empresa.test
sudo systemctl enable --now named

# Kea DHCPv4 (somente enp0s8)
sudo cp /opt/console/app/deploy/kea/kea-dhcp4.conf /etc/kea/kea-dhcp4.conf
sudo chown root:_kea /etc/kea/kea-dhcp4.conf && sudo chmod 640 /etc/kea/kea-dhcp4.conf
sudo runuser -u _kea -- /usr/sbin/kea-dhcp4 -t /etc/kea/kea-dhcp4.conf
sudo systemctl enable --now kea-dhcp4-server

# NetFlow (Opção 25)
sudo cp /opt/console/app/deploy/netflow/netflow.env.example /etc/console/netflow.env
sudo cp /opt/console/app/deploy/netflow/console-nfcapd.service /etc/systemd/system/
sudo cp /opt/console/app/deploy/netflow/console-softflowd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now console-nfcapd console-softflowd
```

### 3.6 Agente VDI no Host Físico Windows

1. Copie `vdi_agente/vdi_agente.env.example` para `vdi_agente/vdi_agente.env` e preencha `VDI_TOKEN` (idêntico a `CONSOLE_VDI_TOKEN` no Debian), `VDI_BASE_VM=BASE-LINUX-v1` e `VDI_CLONE_DIR`.
2. Libere a porta TCP `8780` apenas para a sub-rede Host-Only (`192.168.56.0/24`) no Firewall do Windows e execute:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\vdi_agente\vdi_agente.ps1
   ```

---

## 4. Índice da Documentação (`docs/`)

- **[Relatório Técnico Final Completo em PDF (com evidências e testes)](docs/Relatorio_Final_CoreLab_N2.pdf)**
- [Infraestrutura, Topologia e Migração DHCP/DNS](docs/infraestrutura.md)
- [Arquitetura, Segurança, Modelo de Dados, Permissões e API](docs/arquitetura_e_api.md)
- [Serviço Exclusivo (Opção 25) — Registro e Experimento NetFlow](docs/experimento_netflow.md)
- [Manual Operacional e Matriz de Rastreabilidade](docs/manual_e_rastreabilidade.md)
- **Registros de Decisão Arquitetural (`docs/adr/`):**
  - [ADR-001 — Micro-Agente Local Privilegiado e HTTPS Independente](docs/adr/ADR-001-agente-local-e-https-independente.md)
  - [ADR-002 — DNS Interno com BIND 9 e DHCPv4 com Kea](docs/adr/ADR-002-dns-bind9-e-dhcp-kea.md)
  - [ADR-003 — Laboratório Virtual (VDI) com Agente Windows via Host-Only](docs/adr/ADR-003-vdi-host-only-e-agente-windows.md)
  - [ADR-004 — Serviço Exclusivo: Coletor de Fluxos NetFlow (Opção 25)](docs/adr/ADR-004-servico-exclusivo-netflow.md)
