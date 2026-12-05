#!/usr/bin/env python3
"""Micro-agente local privilegiado do Console N2 (independente de SSH e Apache).

Escuta exclusivamente em 127.0.0.1 e exige Bearer token em tempo constante.
Nunca utiliza shell=True; toda operação passa por allowlists estritas.
"""

from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import parse_qs, urlparse

HOST = os.environ.get("AGENTE_HOST", "127.0.0.1")
PORT = int(os.environ.get("AGENTE_PORT", "8765"))
TOKEN = os.environ.get("AGENTE_TOKEN", "").strip()
BACKUP_ROOT = os.environ.get("AGENTE_BACKUP_DIR", "/var/backups/console-configs")

SERVICOS_PERMITIDOS = {"apache2", "vsftpd", "postfix", "dovecot", "ssh"}
ACOES_PERMITIDAS = {"start", "stop", "restart"}
NOME_BACKUP_VALIDO = re.compile(r"^[A-Za-z0-9._-]{1,120}$")

CONFIGS = {
    "vsftpd": {
        "arquivo": "/etc/vsftpd.conf",
        "parametro": "max_clients",
        "min": 5,
        "max": 200,
        "unidade": "vsftpd",
        "separador": "=",
    },
    "postfix": {
        "arquivo": "/etc/postfix/main.cf",
        "parametro": "message_size_limit",
        "min": 1048576,
        "max": 52428800,
        "unidade": "postfix",
        "separador": "=",
    },
    "dovecot": {
        "arquivo": "/etc/dovecot/conf.d/99-laboratorio.conf",
        "parametro": "mail_max_userip_connections",
        "min": 5,
        "max": 100,
        "unidade": "dovecot",
        "separador": "=",
    },
    "ssh": {
        "arquivo": "/etc/ssh/sshd_config.d/20-console-params.conf",
        "parametro": "MaxAuthTries",
        "min": 2,
        "max": 10,
        "unidade": "ssh",
        "separador": " ",
    },
}


def _rodar(cmd, timeout=20):
    return subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _estado_systemd(servico):
    r = _rodar(
        ["systemctl", "show", servico, "-p", "ActiveState", "-p", "SubState", "--no-pager"],
        timeout=10,
    )
    dados = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
    return {
        "active_state": dados.get("ActiveState", "unknown"),
        "sub_state": dados.get("SubState", "unknown"),
    }


def _recarregar_servico(servico, preferir_reload=True):
    if preferir_reload:
        r = _rodar(["systemctl", "reload", servico], timeout=20)
        if r.returncode == 0:
            return True, ""
    r = _rodar(["systemctl", "restart", servico], timeout=25)
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:200]
    return True, ""


def _dir_backup(servico):
    caminho = os.path.join(BACKUP_ROOT, servico)
    os.makedirs(caminho, mode=0o700, exist_ok=True)
    return caminho


def _listar_backups(servico):
    pasta = _dir_backup(servico)
    nomes = [
        n
        for n in os.listdir(pasta)
        if NOME_BACKUP_VALIDO.match(n) and os.path.isfile(os.path.join(pasta, n))
    ]
    nomes.sort(reverse=True)
    return nomes[:20]


def _criar_backup(servico, arquivo):
    pasta = _dir_backup(servico)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = os.path.basename(arquivo)
    if os.path.exists(arquivo):
        nome = f"{ts}-{base}"
        destino = os.path.join(pasta, nome)
        shutil.copy2(arquivo, destino)
    else:
        nome = f"{ts}-{base}.ausente"
        destino = os.path.join(pasta, nome)
        with open(destino, "w", encoding="utf-8") as f:
            f.write("")
    return nome, destino


def _restaurar_arquivo(arquivo, caminho_backup):
    if caminho_backup.endswith(".ausente"):
        if os.path.exists(arquivo):
            os.remove(arquivo)
    else:
        os.makedirs(os.path.dirname(arquivo), exist_ok=True)
        shutil.copy2(caminho_backup, arquivo)


def _ler_valor_parametro(servico):
    cfg = CONFIGS[servico]
    arquivo = cfg["arquivo"]
    param = cfg["parametro"]
    if servico == "postfix":
        r = _rodar(["postconf", "-h", param], timeout=10)
        if r.returncode == 0:
            return r.stdout.strip()
        return None
    if not os.path.exists(arquivo):
        return None
    padrao = re.compile(rf"^\s*{re.escape(param)}\s*(?:=|\s)\s*(\S+)", re.IGNORECASE)
    valor = None
    with open(arquivo, encoding="utf-8", errors="replace") as f:
        for linha in f:
            if linha.lstrip().startswith("#"):
                continue
            m = padrao.match(linha)
            if m:
                valor = m.group(1)
    return valor


def _atualizar_arquivo_diretiva(arquivo, parametro, valor, separador="="):
    linhas = []
    if os.path.exists(arquivo):
        with open(arquivo, encoding="utf-8", errors="replace") as f:
            linhas = f.readlines()
    padrao = re.compile(rf"^\s*{re.escape(parametro)}\s*(?:=|\s)", re.IGNORECASE)
    nova_linha = f"{parametro}{separador}{valor}\n"
    substituiu = False
    saida = []
    for linha in linhas:
        if not linha.lstrip().startswith("#") and padrao.match(linha):
            if not substituiu:
                saida.append(nova_linha)
                substituiu = True
        else:
            saida.append(linha)
    if not substituiu:
        if saida and not saida[-1].endswith("\n"):
            saida[-1] += "\n"
        saida.append(nova_linha)
    os.makedirs(os.path.dirname(arquivo), exist_ok=True)
    with open(arquivo, "w", encoding="utf-8") as f:
        f.writelines(saida)


def _validar_sintaxe(servico):
    if servico == "postfix":
        r = _rodar(["postfix", "check"], timeout=15)
        return r.returncode == 0, (r.stderr or r.stdout).strip()[:200]
    if servico == "dovecot":
        r = _rodar(["doveconf", "-n"], timeout=15)
        return r.returncode == 0, (r.stderr or r.stdout).strip()[:200]
    if servico == "ssh":
        r = _rodar(["/usr/sbin/sshd", "-t"], timeout=15)
        return r.returncode == 0, (r.stderr or r.stdout).strip()[:200]
    return True, ""


def _acao_servico(servico, acao):
    if servico not in SERVICOS_PERMITIDOS:
        return 400, {"erro": "servico_invalido", "mensagem": "Serviço não permitido."}
    if acao not in ACOES_PERMITIDAS:
        return 400, {"erro": "acao_invalida", "mensagem": "Ação não permitida."}
    r = _rodar(["systemctl", acao, servico], timeout=25)
    estado = _estado_systemd(servico)
    if r.returncode != 0:
        return 500, {
            "erro": "falha_systemctl",
            "mensagem": f"Falha ao executar {acao} em {servico}.",
            "estado": estado,
        }
    return 200, {"ok": True, "servico": servico, "acao": acao, "estado": estado}


def _fila_postfix():
    r = _rodar(["postqueue", "-p"], timeout=10)
    if r.returncode != 0:
        return 500, {"erro": "fila_indisponivel", "mensagem": "Não foi possível consultar a fila do Postfix."}
    saida = (r.stdout or "").strip()
    if "Mail queue is empty" in saida:
        return 200, {"total": 0, "resumo": "Fila vazia (0 mensagens).", "saida": saida}
    m = re.search(r"in\s+(\d+)\s+Request", saida)
    total = int(m.group(1)) if m else max(0, len([l for l in saida.splitlines() if l[:1].isalnum()]) - 1)
    linhas = saida.splitlines()
    resumo = linhas[-1] if linhas else f"{total} mensagem(ns) na fila"
    return 200, {"total": total, "resumo": resumo[:200], "saida": saida[:4000]}


def _ler_config(servico):
    if servico not in CONFIGS:
        return 400, {"erro": "servico_invalido", "mensagem": "Serviço de configuração não suportado."}
    cfg = CONFIGS[servico]
    return 200, {
        "servico": servico,
        "arquivo": cfg["arquivo"],
        "parametro": cfg["parametro"],
        "valor_atual": _ler_valor_parametro(servico),
        "min": cfg["min"],
        "max": cfg["max"],
        "backups": _listar_backups(servico),
    }


def _aplicar_config(servico, valor_raw):
    if servico not in CONFIGS:
        return 400, {"erro": "servico_invalido", "mensagem": "Serviço de configuração não suportado."}
    cfg = CONFIGS[servico]
    try:
        valor = int(valor_raw)
    except (TypeError, ValueError):
        return 400, {"erro": "valor_invalido", "mensagem": "O valor deve ser um número inteiro."}
    if not (cfg["min"] <= valor <= cfg["max"]):
        return 400, {
            "erro": "fora_da_faixa",
            "mensagem": f"Valor fora da faixa permitida ({cfg['min']} a {cfg['max']}).",
        }

    anterior = _ler_valor_parametro(servico)
    nome_bkp, caminho_bkp = _criar_backup(servico, cfg["arquivo"])
    try:
        if servico == "postfix":
            r = _rodar(["postconf", "-e", f"{cfg['parametro']}={valor}"], timeout=15)
            if r.returncode != 0:
                raise RuntimeError("postconf falhou")
        elif servico == "ssh":
            os.makedirs(os.path.dirname(cfg["arquivo"]), exist_ok=True)
            with open(cfg["arquivo"], "w", encoding="utf-8") as f:
                f.write(f"# Gerenciado pelo Console N2\n{cfg['parametro']} {valor}\n")
        else:
            _atualizar_arquivo_diretiva(cfg["arquivo"], cfg["parametro"], valor, cfg["separador"])

        valido, erro_val = _validar_sintaxe(servico)
        if not valido:
            raise RuntimeError(f"validação falhou: {erro_val}")

        preferir_reload = servico != "vsftpd"
        ok_reload, erro_reload = _recarregar_servico(cfg["unidade"], preferir_reload=preferir_reload)
        if not ok_reload:
            raise RuntimeError(f"recarga falhou: {erro_reload}")

        estado = _estado_systemd(cfg["unidade"])
        if estado["active_state"] != "active":
            raise RuntimeError(f"serviço não permaneceu ativo ({estado['active_state']})")
    except Exception as e:
        _restaurar_arquivo(cfg["arquivo"], caminho_bkp)
        _recarregar_servico(cfg["unidade"], preferir_reload=(servico != "vsftpd"))
        return 500, {
            "erro": "aplicacao_falhou_rollback",
            "mensagem": f"Falha ao aplicar configuração ({str(e)[:160]}). Backup restaurado automaticamente.",
            "backup_restaurado": nome_bkp,
        }

    return 200, {
        "ok": True,
        "servico": servico,
        "parametro": cfg["parametro"],
        "anterior": anterior,
        "atual": str(valor),
        "backup": nome_bkp,
        "estado": estado,
    }


def _restaurar_config(servico, nome_backup):
    if servico not in CONFIGS:
        return 400, {"erro": "servico_invalido", "mensagem": "Serviço de configuração não suportado."}
    if not isinstance(nome_backup, str) or not NOME_BACKUP_VALIDO.match(nome_backup) or ".." in nome_backup:
        return 400, {"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}

    pasta = os.path.realpath(_dir_backup(servico))
    caminho = os.path.realpath(os.path.join(pasta, nome_backup))
    if not caminho.startswith(pasta + os.sep) or not os.path.isfile(caminho):
        return 404, {"erro": "nao_encontrado", "mensagem": "Backup não encontrado."}

    cfg = CONFIGS[servico]
    _restaurar_arquivo(cfg["arquivo"], caminho)
    valido, erro_val = _validar_sintaxe(servico)
    if not valido:
        return 500, {"erro": "validacao_falhou", "mensagem": f"Sintaxe inválida após restauração: {erro_val}"}

    ok_reload, erro_reload = _recarregar_servico(cfg["unidade"], preferir_reload=(servico != "vsftpd"))
    if not ok_reload:
        return 500, {"erro": "reload_falhou", "mensagem": f"Falha ao recarregar {servico}: {erro_reload}"}

    estado = _estado_systemd(cfg["unidade"])
    return 200, {
        "ok": True,
        "servico": servico,
        "backup": nome_backup,
        "valor_atual": _ler_valor_parametro(servico),
        "estado": estado,
    }


class AgenteHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write(f"[agente] {self.address_string()} - {fmt % args}\n")

    def _responder(self, codigo, corpo):
        payload = json.dumps(corpo, ensure_ascii=False).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _autenticado(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        recebido = auth[7:].strip()
        return bool(TOKEN) and hmac.compare_digest(recebido, TOKEN)

    def _ler_json(self):
        try:
            tam = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if tam <= 0 or tam > 65536:
            return None
        try:
            dados = json.loads(self.rfile.read(tam).decode("utf-8"))
            return dados if isinstance(dados, dict) else None
        except (ValueError, UnicodeDecodeError):
            return None

    def do_GET(self):
        if not self._autenticado():
            self._responder(401, {"erro": "nao_autorizado", "mensagem": "Token inválido."})
            return
        parsed = urlparse(self.path)
        if parsed.path == "/saude":
            self._responder(200, {"ok": True, "pid": os.getpid()})
        elif parsed.path == "/email/fila":
            st, body = _fila_postfix()
            self._responder(st, body)
        elif parsed.path == "/config/ler":
            qs = parse_qs(parsed.query)
            servico = (qs.get("servico") or [""])[0]
            st, body = _ler_config(servico)
            self._responder(st, body)
        else:
            self._responder(404, {"erro": "nao_encontrado", "mensagem": "Rota inexistente."})

    def do_POST(self):
        if not self._autenticado():
            self._responder(401, {"erro": "nao_autorizado", "mensagem": "Token inválido."})
            return
        dados = self._ler_json()
        if dados is None:
            self._responder(400, {"erro": "json_invalido", "mensagem": "Corpo JSON inválido."})
            return
        parsed = urlparse(self.path)
        if parsed.path == "/servico/acao":
            st, body = _acao_servico(dados.get("servico", ""), dados.get("acao", ""))
            self._responder(st, body)
        elif parsed.path == "/config/aplicar":
            st, body = _aplicar_config(dados.get("servico", ""), dados.get("valor"))
            self._responder(st, body)
        elif parsed.path == "/config/restaurar":
            st, body = _restaurar_config(dados.get("servico", ""), dados.get("backup", ""))
            self._responder(st, body)
        else:
            self._responder(404, {"erro": "nao_encontrado", "mensagem": "Rota inexistente."})


def main():
    if not TOKEN:
        sys.stderr.write("ERRO: defina AGENTE_TOKEN em /etc/console/agente.env\n")
        sys.exit(2)
    if HOST not in ("127.0.0.1", "localhost", "::1"):
        sys.stderr.write("ERRO: o agente local deve escutar apenas em loopback (127.0.0.1).\n")
        sys.exit(2)
    srv = ThreadingHTTPServer((HOST, PORT), AgenteHandler)
    sys.stderr.write(f"[agente] escutando em http://{HOST}:{PORT}\n")
    srv.serve_forever()


if __name__ == "__main__":
    main()
