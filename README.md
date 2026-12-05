# Console integrado de serviços — Redes II · N2 · Parte 1

Console web (Django) que coordena, pelo navegador, os serviços do laboratório da N1:
Apache, vsftpd, Postfix, Dovecot e OpenSSH. Roda no Debian (192.168.100.10) e é acessado
pelo navegador do Ubuntu (192.168.100.20) na rede interna `lab`.

## Arquitetura
- **Frontend**: templates Django + `console.css` + `console.js` + Chart.js local (sem CDN).
- **Backend**: `painel/views.py` (rotas e API JSON), `painel/permissoes.py` (perfis e permissões).
- **Integração**: `painel/integracao/` — `ftplib`, `smtplib`, `imaplib`, `paramiko`, `psutil`, `systemctl`.
- **Persistência**: SQLite (`/var/lib/console/db.sqlite3`): usuários, sessões, contas autorizadas e
  o hostname original. Mensagens ficam no IMAP e arquivos no vsftpd, como na N1.

## Perfis e permissões
| Perfil | Consulta | Enviar arquivo | Enviar e-mail | Alterar hostname |
|---|---|---|---|---|
| administrador | tudo | sim | sim (contas autorizadas) | sim |
| operador | tudo | sim | sim (contas autorizadas) | não |
| leitor | tudo | não | não | não |

## Intervalos de atualização
Métricas e estados: 5 s (coletor em segundo plano). Teste HTTP: 15 s. Banners de protocolo: 30 s.
Logs: sob demanda. A interface consulta `/api/visao-geral/` a cada 5 s (polling).

## Instalação (resumo; passo a passo no guia)
1. `sudo apt install python3 python3-venv git openssl`
2. Usuário `console`, diretórios `/opt/console`, `/etc/console`, `/var/lib/console`.
3. `python3 -m venv /opt/console/venv && /opt/console/venv/bin/pip install -r requirements.txt`
4. Copiar `config/console.env.example` para `/etc/console/console.env` e preencher; criar
   `/etc/console/contas_email.json` a partir de `config/contas_email.example.json`.
5. Conta técnica SSH: `deploy/console-gateway`, `deploy/console-hostname`, `deploy/sudoers-console`,
   `deploy/sshd-console.conf`; chave e `known_hosts` em `/etc/console/ssh/`.
6. `sudo -u console bin/manage migrate && sudo -u console bin/manage criar_perfis`
7. `sudo -u console bin/manage createsuperuser` e `criar_usuario` (operador e leitor).
8. `sudo cp config/console.service /etc/systemd/system/ && sudo systemctl enable --now console`

## Verificação
`python3 tools/verificar_console.py` executa as verificações de aceitação (login, métricas, HTTP,
FTP, e-mail, SSH, logs, permissões) e imprime PASS/FAIL. Senhas são lidas do ambiente
(`ADM_PASS`, `OP_PASS`, `LEI_PASS`), nunca do código.

## Segurança
Chave privada SSH e `known_hosts` fora do repositório; conta técnica com comando forçado e `sudo`
limitado a um wrapper; senhas com PBKDF2; sessão com cookie HttpOnly/SameSite; CSRF em todo POST;
nomes, caminhos, destinatários, tipos e tamanhos validados; credenciais fora de código, logs e
frontend. Laboratório isolado: não exponha o console nem os protocolos sem TLS à Internet.

## Versões
Ver `requirements.txt` (Django 5.2 LTS, gunicorn, whitenoise, paramiko, psutil) e Chart.js 4.4.7.
