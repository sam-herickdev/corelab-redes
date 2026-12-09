# ADR-001 — Micro-Agente Local Privilegiado e HTTPS Independente no Gunicorn

**Data:** 2026-12-05  
**Autor:** Samuel Herick Rocha Batista Alves (IFCE Campus Acopiara)  
**Status:** Aceita e implementada

---

## Contexto
Na evolução do CoreLab para a Parte Final (`PARTEFINALLAB.pdf`, Seções 5 e 6), o console passou a exigir:
1. Iniciar, parar e reiniciar os serviços do Debian (`apache2`, `vsftpd`, `postfix`, `dovecot`, `ssh`, `named`, `kea-dhcp4-server`, `console-nfcapd`, `console-softflowd`) e editar configurações validadas com backup/rollback.
2. Operar o próprio canal **SSH** e o **Apache** sem derrubar o painel nem perder a capacidade de iniciá-los novamente.
3. Nunca executar a aplicação web Django como `root` nem conceder `sudo` irrestrito ao processo web.
4. Servir o console obrigatoriamente sobre **HTTPS**.

## Decisão
1. **Micro-agente local independente (`deploy/console-agente.py` + `console-agente.service`):**
   - Processo Python puro (`http.server.ThreadingHTTPServer`) rodando como `root`, preso estritamente em loopback (`127.0.0.1:8765`), autenticado via cabeçalho `Authorization: Bearer <AGENTE_TOKEN>` comparado em tempo constante (`hmac.compare_digest`).
   - Todas as chamadas externas usam `subprocess.run([...], shell=False)` com allowlists estritas, validação de sintaxe antes da recarga (`postfix check`, `doveconf -n`, `sshd -t`, `named-checkzone`, `named-checkconf`, `kea-dhcp4 -t`), backups datados em `/var/backups/console-configs/` (protegidos contra path traversal) e rollback automático em falha.
2. **Gunicorn HTTPS direto na porta `8000`:**
   - O `console.service` roda como usuário sem privilégios `console` (`NoNewPrivileges=yes`, `ProtectSystem=full`, `ProtectHome=yes`) com TLS direto (`--certfile`/`--keyfile`, certificado autoassinado para `console.empresa.test` e `192.168.100.10`), totalmente desacoplado do Apache (`:80`).

## Alternativas Consideradas
- **Executar `sudo` diretamente do Django:** rejeitada porque expandiria a superfície de ataque do processo web e violaria `NoNewPrivileges=yes`.
- **Controlar serviços exclusivamente por SSH (`paramiko`):** rejeitada porque parar o `sshd` impediria o painel de iniciar o SSH novamente.
- **Usar Apache como proxy reverso HTTPS do console:** rejeitada porque parar o Apache pelo painel derrubaria o próprio acesso ao console.

## Consequências e Limites
- **Positivas:** o painel continua 100% acessível mesmo com `apache2` e `ssh` parados, permitindo demonstrar o ciclo completo (parar → confirmar indisponibilidade → iniciar → confirmar recuperação) sem intervenção manual no console da VM. O processo web não tem privilégios de `root`.
- **Limites:** o certificado TLS é autoassinado (adequado apenas à rede interna isolada `lab`, exigindo aceite no navegador do Ubuntu); o token compartilhado entre `/etc/console/console.env` e `/etc/console/agente.env` depende de permissões de arquivo (`640`/`600`) no SO.
