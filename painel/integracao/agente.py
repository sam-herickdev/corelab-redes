"""Cliente HTTP para o micro-agente local privilegiado (127.0.0.1:8765)."""

import json
import logging
import socket
import urllib.error
import urllib.parse
import urllib.request

from django.conf import settings

from .erros import ErroConsole

log = logging.getLogger("painel.agente")
TIMEOUT_PADRAO = 20

SERVICOS_CICLO = (
    "apache2",
    "vsftpd",
    "postfix",
    "dovecot",
    "ssh",
    "named",
    "kea-dhcp4-server",
    "console-nfcapd",
    "console-softflowd",
)
ACOES_CICLO = {
    "iniciar": "start",
    "parar": "stop",
    "reiniciar": "restart",
}
CONFIGS_PERMITIDAS = {
    "vsftpd": {"parametro": "max_clients", "min": 5, "max": 200, "unidade": "conexões"},
    "postfix": {"parametro": "message_size_limit", "min": 1048576, "max": 52428800, "unidade": "bytes"},
    "dovecot": {"parametro": "mail_max_userip_connections", "min": 5, "max": 100, "unidade": "conexões"},
    "ssh": {"parametro": "MaxAuthTries", "min": 2, "max": 10, "unidade": "tentativas"},
}


def _requisicao(metodo, caminho, corpo=None, timeout=TIMEOUT_PADRAO):
    token = getattr(settings, "AGENTE_TOKEN", "")
    base = getattr(settings, "AGENTE_URL", "http://127.0.0.1:8765")
    if not token:
        raise ErroConsole(
            "Token do agente local não configurado (CONSOLE_AGENTE_TOKEN).", "agente_config"
        )
    url = base + caminho
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    data = None
    if corpo is not None:
        data = json.dumps(corpo).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            bruto = resp.read().decode("utf-8", "replace")
            return json.loads(bruto) if bruto else {}
    except urllib.error.HTTPError as e:
        try:
            err_json = json.loads(e.read().decode("utf-8", "replace"))
        except ValueError:
            err_json = {}
        msg = err_json.get("mensagem") or f"O agente local retornou erro (HTTP {e.code})."
        if e.code == 401:
            raise ErroConsole("Falha de autenticação com o agente local.", "agente_auth") from e
        if e.code == 404:
            raise ErroConsole(msg, "nao_encontrado") from e
        if e.code == 400:
            raise ErroConsole(msg, err_json.get("erro", "agente_invalido")) from e
        raise ErroConsole(msg, "agente_comando") from e
    except (TimeoutError, socket.timeout) as e:
        raise TimeoutError("Tempo esgotado comunicando com o agente local.") from e
    except (urllib.error.URLError, OSError) as e:
        log.warning("agente local indisponível: %s", e.__class__.__name__)
        raise ErroConsole(
            "Agente local indisponível. Verifique se o serviço console-agente está ativo.",
            "agente_indisponivel",
        ) from e


def saude():
    return _requisicao("GET", "/saude", timeout=5)


def executar_acao_servico(servico, acao):
    if servico not in SERVICOS_CICLO:
        raise ErroConsole("Serviço não permitido.", "servico_invalido")
    acao_sys = ACOES_CICLO.get(acao, acao)
    if acao_sys not in ("start", "stop", "restart"):
        raise ErroConsole("Ação de serviço não permitida.", "acao_invalida")
    return _requisicao("POST", "/servico/acao", {"servico": servico, "acao": acao_sys}, timeout=30)


def fila_postfix():
    return _requisicao("GET", "/email/fila", timeout=10)


def ler_config(servico):
    if servico not in CONFIGS_PERMITIDAS:
        raise ErroConsole("Serviço de configuração não suportado.", "servico_invalido")
    qs = urllib.parse.urlencode({"servico": servico})
    dados = _requisicao("GET", f"/config/ler?{qs}", timeout=10)
    dados["unidade_medida"] = CONFIGS_PERMITIDAS[servico]["unidade"]
    return dados


def aplicar_config(servico, valor):
    if servico not in CONFIGS_PERMITIDAS:
        raise ErroConsole("Serviço de configuração não suportado.", "servico_invalido")
    meta = CONFIGS_PERMITIDAS[servico]
    try:
        num = int(valor)
    except (TypeError, ValueError) as e:
        raise ErroConsole("Informe um número inteiro válido.", "valor_invalido") from e
    if not (meta["min"] <= num <= meta["max"]):
        raise ErroConsole(
            f"Valor fora da faixa permitida ({meta['min']} a {meta['max']}).", "fora_da_faixa"
        )
    return _requisicao("POST", "/config/aplicar", {"servico": servico, "valor": num}, timeout=30)


def restaurar_config(servico, backup):
    if servico not in CONFIGS_PERMITIDAS:
        raise ErroConsole("Serviço de configuração não suportado.", "servico_invalido")
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        raise ErroConsole("Nome de backup inválido.", "backup_invalido")
    return _requisicao("POST", "/config/restaurar", {"servico": servico, "backup": backup}, timeout=30)


def dns_zonas():
    return _requisicao("GET", "/dns/zonas", timeout=10)


def dns_adicionar_registro(zona, nome, tipo, valor, prioridade=None):
    payload = {"zona": zona, "nome": nome, "tipo": tipo, "valor": valor}
    if prioridade not in (None, ""):
        payload["prioridade"] = prioridade
    return _requisicao("POST", "/dns/registro/adicionar", payload, timeout=30)


def dns_remover_registro(zona, nome, tipo, valor):
    return _requisicao(
        "POST",
        "/dns/registro/remover",
        {"zona": zona, "nome": nome, "tipo": tipo, "valor": valor},
        timeout=30,
    )


def dns_restaurar_zona(zona, backup):
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        raise ErroConsole("Nome de backup inválido.", "backup_invalido")
    return _requisicao("POST", "/dns/restaurar", {"zona": zona, "backup": backup}, timeout=30)


def dhcp_estado():
    return _requisicao("GET", "/dhcp/estado", timeout=10)


def dhcp_adicionar_reserva(hw_address, ip_address, hostname=""):
    payload = {"hw_address": hw_address, "ip_address": ip_address}
    if hostname:
        payload["hostname"] = hostname
    return _requisicao("POST", "/dhcp/reserva/adicionar", payload, timeout=30)


def dhcp_remover_reserva(hw_address="", ip_address=""):
    return _requisicao(
        "POST",
        "/dhcp/reserva/remover",
        {"hw_address": hw_address, "ip_address": ip_address},
        timeout=30,
    )


def dhcp_restaurar(backup):
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        raise ErroConsole("Nome de backup inválido.", "backup_invalido")
    return _requisicao("POST", "/dhcp/restaurar", {"backup": backup}, timeout=30)


def netflow_resumo(limite=50):
    try:
        lim = max(10, min(int(limite), 200))
    except (TypeError, ValueError):
        lim = 50
    qs = urllib.parse.urlencode({"limite": lim})
    return _requisicao("GET", f"/netflow/resumo?{qs}", timeout=15)


def netflow_aplicar_config(versao, maxlife, limiar_mb):
    return _requisicao(
        "POST",
        "/netflow/config/aplicar",
        {"versao": int(versao), "maxlife": int(maxlife), "limiar_mb": int(limiar_mb)},
        timeout=30,
    )


def netflow_restaurar_config(backup):
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        raise ErroConsole("Nome de backup inválido.", "backup_invalido")
    return _requisicao("POST", "/netflow/config/restaurar", {"backup": backup}, timeout=30)
