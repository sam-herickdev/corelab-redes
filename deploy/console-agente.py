#!/usr/bin/env python3
"""Micro-agente local privilegiado do Console N2 (independente de SSH e Apache).

Escuta exclusivamente em 127.0.0.1 e exige Bearer token em tempo constante.
Nunca utiliza shell=True; toda operação passa por allowlists estritas.
"""

import csv
from datetime import datetime, timezone
try:
    import grp
except ImportError:
    grp = None
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlparse

HOST = os.environ.get("AGENTE_HOST", "127.0.0.1")
PORT = int(os.environ.get("AGENTE_PORT", "8765"))
TOKEN = os.environ.get("AGENTE_TOKEN", "").strip()
BACKUP_ROOT = os.environ.get("AGENTE_BACKUP_DIR", "/var/backups/console-configs")

SERVICOS_PERMITIDOS = {
    "apache2",
    "vsftpd",
    "postfix",
    "dovecot",
    "ssh",
    "named",
    "kea-dhcp4-server",
    "console-nfcapd",
    "console-softflowd",
}
ACOES_PERMITIDAS = {"start", "stop", "restart"}
NOME_BACKUP_VALIDO = re.compile(r"^[A-Za-z0-9._-]{1,120}$")

NETFLOW_ENV = "/etc/console/netflow.env"
NETFLOW_DIR = "/var/cache/nfdump"
NETFLOW_PADRAO = {
    "NETFLOW_INTERFACE": "enp0s8",
    "NETFLOW_COLETOR": "192.168.100.10:2055",
    "NETFLOW_VERSAO": "9",
    "NETFLOW_MAXLIFE": "60",
    "NETFLOW_EXPINT": "15",
    "NETFLOW_LIMIAR_MB": "50",
}

KEA_CONF = "/etc/kea/kea-dhcp4.conf"
KEA_LEASES = "/var/lib/kea/kea-leases4.csv"
KEA_SUBNET = ipaddress.IPv4Network("192.168.100.0/24")
KEA_IP_SERVIDOR = ipaddress.IPv4Address("192.168.100.10")
MAC_VALIDO = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
HOSTNAME_DHCP = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

ZONAS_DNS = {
    "direta": {"nome": "empresa.test", "arquivo": "/etc/bind/zones/db.empresa.test"},
    "reversa": {"nome": "100.168.192.in-addr.arpa", "arquivo": "/etc/bind/zones/db.192.168.100"},
}
DNS_ROTULO = re.compile(
    r"^(?:@|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)$"
)
DNS_FQDN = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
LINHA_REGISTRO_DNS = re.compile(
    r"^\s*(\S+)\s+(?:(\d+)\s+)?IN\s+(A|CNAME|MX|TXT|PTR|NS)\s+(.+?)\s*$", re.IGNORECASE
)
SOA_SERIAL_RE = re.compile(
    r"(IN\s+SOA\s+\S+\s+\S+\s*\(\s*)(\d{8,10})", re.IGNORECASE | re.DOTALL
)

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


def _strip_comentario_dns(valor):
    dentro_aspas = False
    for i, ch in enumerate(valor):
        if ch == '"':
            dentro_aspas = not dentro_aspas
        elif ch == ";" and not dentro_aspas:
            return valor[:i].strip()
    return valor.strip()


def _parse_zona_dns(zona_chave):
    cfg = ZONAS_DNS[zona_chave]
    arquivo = cfg["arquivo"]
    if not os.path.isfile(arquivo):
        return {
            "chave": zona_chave,
            "nome": cfg["nome"],
            "arquivo": arquivo,
            "existe": False,
            "serial": None,
            "registros": [],
            "backups": _listar_backups(f"dns-{zona_chave}"),
        }
    with open(arquivo, encoding="utf-8", errors="replace") as f:
        texto = f.read()
    m_ser = SOA_SERIAL_RE.search(texto)
    serial = m_ser.group(2) if m_ser else None
    registros = []
    for linha in texto.splitlines():
        limpa = linha.strip()
        if not limpa or limpa.startswith(";") or limpa.startswith("$"):
            continue
        m = LINHA_REGISTRO_DNS.match(linha)
        if not m:
            continue
        nome, _ttl, tipo, valor_bruto = m.group(1), m.group(2), m.group(3).upper(), m.group(4)
        valor = _strip_comentario_dns(valor_bruto)
        protegido = tipo in ("SOA", "NS") or (
            zona_chave == "direta" and nome.lower() == "ns1" and tipo == "A"
        )
        registros.append({"nome": nome, "tipo": tipo, "valor": valor, "protegido": protegido})
    return {
        "chave": zona_chave,
        "nome": cfg["nome"],
        "arquivo": arquivo,
        "existe": True,
        "serial": serial,
        "registros": registros,
        "backups": _listar_backups(f"dns-{zona_chave}"),
    }


def _incrementar_serial_soa(texto):
    m = SOA_SERIAL_RE.search(texto)
    if not m:
        raise RuntimeError("Serial SOA não encontrado no arquivo de zona.")
    atual = int(m.group(2))
    hoje_base = int(datetime.now(timezone.utc).strftime("%Y%m%d") + "01")
    novo = max(hoje_base, atual + 1)
    novo_texto = texto[: m.start(2)] + str(novo) + texto[m.end(2) :]
    return novo_texto, str(novo)


def _validar_registro_dns(zona_chave, nome, tipo, valor, prioridade=None):
    if zona_chave not in ZONAS_DNS:
        raise ValueError("Zona DNS inválida. Use direta ou reversa.")
    tipo = (tipo or "").strip().upper()
    nome = (nome or "").strip()
    valor = (valor or "").strip()

    if zona_chave == "reversa":
        if tipo != "PTR":
            raise ValueError("Na zona reversa apenas registros PTR são permitidos.")
        try:
            octeto = int(nome)
        except (TypeError, ValueError) as e:
            raise ValueError("Na zona reversa, o nome deve ser um octeto inteiro de 1 a 254.") from e
        if not (1 <= octeto <= 254):
            raise ValueError("Octeto fora da faixa permitida (1 a 254).")
        if not valor or not DNS_FQDN.match(valor) or len(valor) > 250:
            raise ValueError("Destino PTR inválido. Informe um FQDN válido (ex.: host.empresa.test.).")
        fqdn = valor.lower() if valor.endswith(".") else valor.lower() + "."
        return str(octeto), "PTR", fqdn

    if tipo not in ("A", "CNAME", "MX", "TXT"):
        raise ValueError("Tipo não permitido na zona direta. Use A, CNAME, MX ou TXT.")
    nome_low = nome.lower()
    if not nome_low or len(nome_low) > 200 or not DNS_ROTULO.match(nome_low):
        raise ValueError("Nome de registro DNS inválido.")

    if tipo == "A":
        try:
            ip = str(ipaddress.IPv4Address(valor))
        except ValueError as e:
            raise ValueError("Endereço IPv4 inválido para registro A.") from e
        return nome_low, "A", ip

    if tipo == "CNAME":
        if nome_low == "@":
            raise ValueError("Não é permitido criar CNAME na raiz da zona (@).")
        if not valor or not DNS_FQDN.match(valor) or len(valor) > 250:
            raise ValueError("Destino CNAME inválido.")
        return nome_low, "CNAME", valor.lower()

    if tipo == "MX":
        prio_raw = prioridade
        destino = valor
        if prio_raw in (None, ""):
            partes = valor.split(None, 1)
            if len(partes) != 2:
                raise ValueError("Informe prioridade (1-65535) e servidor de destino para MX.")
            prio_raw, destino = partes[0], partes[1].strip()
        try:
            prio = int(prio_raw)
        except (TypeError, ValueError) as e:
            raise ValueError("Prioridade MX deve ser um inteiro entre 1 e 65535.") from e
        if not (1 <= prio <= 65535):
            raise ValueError("Prioridade MX fora da faixa (1 a 65535).")
        if not destino or not DNS_FQDN.match(destino) or len(destino) > 250:
            raise ValueError("Destino MX inválido.")
        destino_norm = destino.lower() if destino.endswith(".") else destino.lower() + "."
        return nome_low, "MX", f"{prio} {destino_norm}"

    # TXT
    limpo = valor.strip()
    if limpo.startswith('"') and limpo.endswith('"') and len(limpo) >= 2:
        limpo = limpo[1:-1]
    if not limpo or len(limpo) > 200 or "\n" in limpo or "\r" in limpo or '"' in limpo:
        raise ValueError("Texto TXT inválido (1 a 200 caracteres, sem quebras de linha ou aspas).")
    return nome_low, "TXT", f'"{limpo}"'


def _validar_e_recarregar_dns(nome_zona, arquivo):
    r_zone = _rodar(["named-checkzone", nome_zona, arquivo], timeout=15)
    if r_zone.returncode != 0:
        raise RuntimeError(f"named-checkzone falhou: {(r_zone.stderr or r_zone.stdout).strip()[:200]}")
    r_conf = _rodar(["named-checkconf"], timeout=15)
    if r_conf.returncode != 0:
        raise RuntimeError(f"named-checkconf falhou: {(r_conf.stderr or r_conf.stdout).strip()[:200]}")
    r_rndc = _rodar(["rndc", "reload"], timeout=15)
    if r_rndc.returncode != 0:
        ok_rel, err_rel = _recarregar_servico("named", preferir_reload=True)
        if not ok_rel:
            raise RuntimeError(f"Falha ao recarregar BIND 9: {err_rel}")
    estado = _estado_systemd("named")
    if estado["active_state"] != "active":
        raise RuntimeError(f"BIND 9 não permaneceu ativo ({estado['active_state']})")
    return estado


def _dns_zonas():
    return 200, {
        "servico": _estado_systemd("named"),
        "zonas": {
            "direta": _parse_zona_dns("direta"),
            "reversa": _parse_zona_dns("reversa"),
        },
    }


def _dns_adicionar_registro(dados):
    zona_chave = (dados.get("zona") or "").strip().lower()
    try:
        nome, tipo, valor = _validar_registro_dns(
            zona_chave,
            dados.get("nome"),
            dados.get("tipo"),
            dados.get("valor"),
            dados.get("prioridade"),
        )
    except ValueError as e:
        return 400, {"erro": "registro_invalido", "mensagem": str(e)}

    cfg = ZONAS_DNS[zona_chave]
    arquivo = cfg["arquivo"]
    if not os.path.isfile(arquivo):
        return 500, {"erro": "zona_ausente", "mensagem": f"Arquivo de zona não encontrado: {arquivo}."}

    atual = _parse_zona_dns(zona_chave)
    for r in atual["registros"]:
        if r["nome"].lower() == nome.lower() and r["tipo"] == tipo and r["valor"].lower() == valor.lower():
            return 400, {"erro": "duplicado", "mensagem": "Registro idêntico já existe na zona."}

    nome_bkp, caminho_bkp = _criar_backup(f"dns-{zona_chave}", arquivo)
    try:
        with open(arquivo, encoding="utf-8", errors="replace") as f:
            texto = f.read()
        texto_novo, novo_serial = _incrementar_serial_soa(texto)
        if texto_novo and not texto_novo.endswith("\n"):
            texto_novo += "\n"
        texto_novo += f"{nome:<15} IN      {tipo:<7} {valor}\n"
        with open(arquivo, "w", encoding="utf-8") as f:
            f.write(texto_novo)
        estado = _validar_e_recarregar_dns(cfg["nome"], arquivo)
    except Exception as e:
        _restaurar_arquivo(arquivo, caminho_bkp)
        _rodar(["rndc", "reload"], timeout=10)
        return 500, {
            "erro": "dns_falhou_rollback",
            "mensagem": f"Falha ao aplicar registro ({str(e)[:160]}). Backup restaurado automaticamente.",
            "backup_restaurado": nome_bkp,
        }

    return 200, {
        "ok": True,
        "zona": zona_chave,
        "registro": {"nome": nome, "tipo": tipo, "valor": valor},
        "serial": novo_serial,
        "backup": nome_bkp,
        "estado": estado,
    }


def _dns_remover_registro(dados):
    zona_chave = (dados.get("zona") or "").strip().lower()
    if zona_chave not in ZONAS_DNS:
        return 400, {"erro": "zona_invalida", "mensagem": "Zona DNS inválida."}
    nome_alvo = (dados.get("nome") or "").strip().lower()
    tipo_alvo = (dados.get("tipo") or "").strip().upper()
    valor_alvo = (dados.get("valor") or "").strip().lower()

    if tipo_alvo in ("SOA", "NS") or (zona_chave == "direta" and nome_alvo == "ns1" and tipo_alvo == "A"):
        return 400, {"erro": "registro_protegido", "mensagem": "Registro crítico da zona não pode ser removido."}

    cfg = ZONAS_DNS[zona_chave]
    arquivo = cfg["arquivo"]
    if not os.path.isfile(arquivo):
        return 500, {"erro": "zona_ausente", "mensagem": f"Arquivo de zona não encontrado: {arquivo}."}

    nome_bkp, caminho_bkp = _criar_backup(f"dns-{zona_chave}", arquivo)
    try:
        with open(arquivo, encoding="utf-8", errors="replace") as f:
            linhas = f.readlines()
        nova_lista = []
        removido = False
        for linha in linhas:
            m = LINHA_REGISTRO_DNS.match(linha)
            if m and not removido:
                n, t, v = m.group(1).lower(), m.group(3).upper(), _strip_comentario_dns(m.group(4)).lower()
                if n == nome_alvo and t == tipo_alvo and v == valor_alvo:
                    removido = True
                    continue
            nova_lista.append(linha)
        if not removido:
            return 404, {"erro": "nao_encontrado", "mensagem": "Registro não encontrado na zona."}
        texto_novo, novo_serial = _incrementar_serial_soa("".join(nova_lista))
        with open(arquivo, "w", encoding="utf-8") as f:
            f.write(texto_novo)
        estado = _validar_e_recarregar_dns(cfg["nome"], arquivo)
    except Exception as e:
        _restaurar_arquivo(arquivo, caminho_bkp)
        _rodar(["rndc", "reload"], timeout=10)
        return 500, {
            "erro": "dns_falhou_rollback",
            "mensagem": f"Falha ao remover registro ({str(e)[:160]}). Backup restaurado automaticamente.",
            "backup_restaurado": nome_bkp,
        }

    return 200, {
        "ok": True,
        "zona": zona_chave,
        "removido": {"nome": nome_alvo, "tipo": tipo_alvo, "valor": valor_alvo},
        "serial": novo_serial,
        "backup": nome_bkp,
        "estado": estado,
    }


def _dns_restaurar_zona(dados):
    zona_chave = (dados.get("zona") or "").strip().lower()
    nome_backup = dados.get("backup", "")
    if zona_chave not in ZONAS_DNS:
        return 400, {"erro": "zona_invalida", "mensagem": "Zona DNS inválida."}
    if not isinstance(nome_backup, str) or not NOME_BACKUP_VALIDO.match(nome_backup) or ".." in nome_backup:
        return 400, {"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}

    pasta = os.path.realpath(_dir_backup(f"dns-{zona_chave}"))
    caminho = os.path.realpath(os.path.join(pasta, nome_backup))
    if not caminho.startswith(pasta + os.sep) or not os.path.isfile(caminho):
        return 404, {"erro": "nao_encontrado", "mensagem": "Backup de zona não encontrado."}

    cfg = ZONAS_DNS[zona_chave]
    arquivo = cfg["arquivo"]
    bkp_seg_nome, bkp_seg_caminho = _criar_backup(f"dns-{zona_chave}", arquivo)
    try:
        _restaurar_arquivo(arquivo, caminho)
        with open(arquivo, encoding="utf-8", errors="replace") as f:
            texto = f.read()
        texto_novo, novo_serial = _incrementar_serial_soa(texto)
        with open(arquivo, "w", encoding="utf-8") as f:
            f.write(texto_novo)
        estado = _validar_e_recarregar_dns(cfg["nome"], arquivo)
    except Exception as e:
        _restaurar_arquivo(arquivo, bkp_seg_caminho)
        _rodar(["rndc", "reload"], timeout=10)
        return 500, {
            "erro": "dns_restaurar_falhou",
            "mensagem": f"Falha ao restaurar zona ({str(e)[:160]}). Estado anterior mantido.",
            "backup_seguranca": bkp_seg_nome,
        }

    return 200, {
        "ok": True,
        "zona": zona_chave,
        "backup": nome_backup,
        "serial": novo_serial,
        "estado": estado,
    }


def _carregar_kea_json():
    if not os.path.isfile(KEA_CONF):
        return None
    with open(KEA_CONF, encoding="utf-8", errors="replace") as f:
        return json.load(f)


def _obter_subnet_kea(doc):
    dhcp4 = doc.get("Dhcp4", {})
    subnets = dhcp4.get("subnet4", [])
    if not subnets or not isinstance(subnets, list):
        raise RuntimeError("Nenhuma subnet4 encontrada em kea-dhcp4.conf.")
    return dhcp4, subnets[0]


def _ler_kea_leases(caminho_csv, reservas):
    if not os.path.isfile(caminho_csv):
        return []
    ips_reservados = {r.get("ip-address", "").lower() for r in reservas}
    macs_reservados = {r.get("hw-address", "").lower() for r in reservas}
    ultimos = {}
    with open(caminho_csv, encoding="utf-8", errors="replace", newline="") as f:
        leitor = csv.DictReader(f)
        for linha in leitor:
            ip = (linha.get("address") or "").strip()
            if ip:
                ultimos[ip] = linha
    agora = time.time()
    saida = []
    for ip, linha in sorted(ultimos.items()):
        mac = (linha.get("hwaddr") or "").strip().lower()
        hostname = (linha.get("hostname") or "").strip()
        try:
            valid_lt = int(linha.get("valid_lifetime") or 0)
        except ValueError:
            valid_lt = 0
        try:
            expire = int(linha.get("expire") or 0)
        except ValueError:
            expire = 0
        try:
            state = int(linha.get("state") or 0)
        except ValueError:
            state = 0
        ativa = state == 0 and valid_lt > 0 and expire > agora
        expira_em = (
            datetime.fromtimestamp(expire, tz=timezone.utc).isoformat(timespec="seconds")
            if expire > 0
            else None
        )
        eh_reserva = (ip.lower() in ips_reservados) or (bool(mac) and mac in macs_reservados)
        saida.append(
            {
                "ip_address": ip,
                "hw_address": mac,
                "hostname": hostname,
                "valid_lifetime": valid_lt,
                "expira_em": expira_em,
                "estado": "ativa" if ativa else "expirada",
                "origem": "reserva" if eh_reserva else "dinamica",
            }
        )
    return saida


def _ajustar_permissoes_kea():
    if not os.path.exists(KEA_CONF):
        return
    try:
        if grp is not None:
            gid = grp.getgrnam("_kea").gr_gid
            os.chown(KEA_CONF, 0, gid)
    except (KeyError, OSError, AttributeError):
        pass
    try:
        os.chmod(KEA_CONF, 0o640)
    except OSError:
        pass


def _validar_kea_e_recarregar():
    _ajustar_permissoes_kea()
    bin_kea = "/usr/sbin/kea-dhcp4" if os.path.exists("/usr/sbin/kea-dhcp4") else "kea-dhcp4"
    bin_runuser = shutil.which("runuser")
    if bin_runuser:
        cmd = [bin_runuser, "-u", "_kea", "--", bin_kea, "-t", KEA_CONF]
    else:
        cmd = [bin_kea, "-t", KEA_CONF]
    r_test = _rodar(cmd, timeout=15)
    if r_test.returncode != 0:
        raise RuntimeError(f"kea-dhcp4 -t falhou: {(r_test.stderr or r_test.stdout).strip()[:200]}")
    ok_rel, err_rel = _recarregar_servico("kea-dhcp4-server", preferir_reload=False)
    if not ok_rel:
        raise RuntimeError(f"Falha ao reiniciar kea-dhcp4-server: {err_rel}")
    estado = _estado_systemd("kea-dhcp4-server")
    if estado["active_state"] != "active":
        raise RuntimeError(f"kea-dhcp4-server não permaneceu ativo ({estado['active_state']})")
    return estado


def _dhcp_estado():
    estado_srv = _estado_systemd("kea-dhcp4-server")
    backups = _listar_backups("dhcp")
    try:
        doc = _carregar_kea_json()
    except ValueError as e:
        return 500, {"erro": "kea_json_invalido", "mensagem": f"Configuração Kea inválida: {str(e)[:120]}"}
    if doc is None:
        return 200, {
            "servico": estado_srv,
            "configurado": False,
            "arquivo": KEA_CONF,
            "config": {},
            "reservas": [],
            "concessoes": [],
            "backups": backups,
        }
    dhcp4, sub = _obter_subnet_kea(doc)
    opcoes = {o.get("name"): o.get("data") for o in sub.get("option-data", []) if isinstance(o, dict)}
    reservas_raw = sub.get("reservations", [])
    reservas = [
        {
            "hw_address": (r.get("hw-address") or "").lower(),
            "ip_address": r.get("ip-address") or "",
            "hostname": r.get("hostname") or "",
        }
        for r in reservas_raw
        if isinstance(r, dict)
    ]
    caminho_leases = dhcp4.get("lease-database", {}).get("name") or KEA_LEASES
    concessoes = _ler_kea_leases(caminho_leases, reservas_raw)
    return 200, {
        "servico": estado_srv,
        "configurado": True,
        "arquivo": KEA_CONF,
        "config": {
            "interfaces": dhcp4.get("interfaces-config", {}).get("interfaces", []),
            "subnet": sub.get("subnet", ""),
            "pools": [p.get("pool", "") for p in sub.get("pools", []) if isinstance(p, dict)],
            "dns": opcoes.get("domain-name-servers", ""),
            "dominio": opcoes.get("domain-name", ""),
            "gateway_anunciado": opcoes.get("routers") or None,
            "valid_lifetime": dhcp4.get("valid-lifetime"),
            "renew_timer": dhcp4.get("renew-timer"),
            "rebind_timer": dhcp4.get("rebind-timer"),
        },
        "reservas": reservas,
        "concessoes": concessoes,
        "backups": backups,
    }


def _dhcp_adicionar_reserva(dados):
    mac = (dados.get("hw_address") or "").strip().lower().replace("-", ":")
    ip_str = (dados.get("ip_address") or "").strip()
    hostname = (dados.get("hostname") or "").strip().lower()

    if not MAC_VALIDO.match(mac):
        return 400, {
            "erro": "mac_invalido",
            "mensagem": "MAC inválido. Use o formato aa:bb:cc:dd:ee:ff.",
        }
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return 400, {"erro": "ip_invalido", "mensagem": "Endereço IPv4 inválido."}
    if ip_obj not in KEA_SUBNET:
        return 400, {
            "erro": "fora_subrede",
            "mensagem": f"IP fora da sub-rede permitida ({KEA_SUBNET}).",
        }
    if ip_obj in (KEA_SUBNET.network_address, KEA_SUBNET.broadcast_address, KEA_IP_SERVIDOR):
        return 400, {
            "erro": "ip_reservado_infra",
            "mensagem": "Endereço proibido (rede, broadcast ou IP fixo do servidor Debian 192.168.100.10).",
        }
    if hostname and not HOSTNAME_DHCP.match(hostname):
        return 400, {
            "erro": "hostname_invalido",
            "mensagem": "Hostname inválido (use letras minúsculas, números e hífen).",
        }

    doc = _carregar_kea_json()
    if doc is None:
        return 500, {"erro": "kea_ausente", "mensagem": f"Arquivo não encontrado: {KEA_CONF}."}
    _, sub = _obter_subnet_kea(doc)
    reservas = sub.setdefault("reservations", [])
    for r in reservas:
        if (r.get("hw-address") or "").lower() == mac:
            return 400, {"erro": "duplicado_mac", "mensagem": f"Já existe reserva para o MAC {mac}."}
        if (r.get("ip-address") or "") == str(ip_obj):
            return 400, {"erro": "duplicado_ip", "mensagem": f"Já existe reserva para o IP {ip_obj}."}

    nova = {"hw-address": mac, "ip-address": str(ip_obj)}
    if hostname:
        nova["hostname"] = hostname

    nome_bkp, caminho_bkp = _criar_backup("dhcp", KEA_CONF)
    try:
        reservas.append(nova)
        with open(KEA_CONF, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")
        estado = _validar_kea_e_recarregar()
    except Exception as e:
        _restaurar_arquivo(KEA_CONF, caminho_bkp)
        _ajustar_permissoes_kea()
        _recarregar_servico("kea-dhcp4-server", preferir_reload=False)
        return 500, {
            "erro": "dhcp_falhou_rollback",
            "mensagem": f"Falha ao aplicar reserva ({str(e)[:160]}). Backup restaurado automaticamente.",
            "backup_restaurado": nome_bkp,
        }

    return 200, {
        "ok": True,
        "reserva": {"hw_address": mac, "ip_address": str(ip_obj), "hostname": hostname},
        "backup": nome_bkp,
        "estado": estado,
    }


def _dhcp_remover_reserva(dados):
    mac = (dados.get("hw_address") or "").strip().lower().replace("-", ":")
    ip_str = (dados.get("ip_address") or "").strip()
    if not mac and not ip_str:
        return 400, {"erro": "identificador_ausente", "mensagem": "Informe hw_address ou ip_address."}

    doc = _carregar_kea_json()
    if doc is None:
        return 500, {"erro": "kea_ausente", "mensagem": f"Arquivo não encontrado: {KEA_CONF}."}
    _, sub = _obter_subnet_kea(doc)
    reservas = sub.get("reservations", [])
    restantes = []
    removida = None
    for r in reservas:
        bate_mac = bool(mac) and (r.get("hw-address") or "").lower() == mac
        bate_ip = bool(ip_str) and (r.get("ip-address") or "") == ip_str
        if removida is None and (bate_mac or bate_ip):
            removida = r
            continue
        restantes.append(r)

    if removida is None:
        return 404, {"erro": "nao_encontrada", "mensagem": "Reserva DHCP não encontrada."}

    nome_bkp, caminho_bkp = _criar_backup("dhcp", KEA_CONF)
    try:
        sub["reservations"] = restantes
        with open(KEA_CONF, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")
        estado = _validar_kea_e_recarregar()
    except Exception as e:
        _restaurar_arquivo(KEA_CONF, caminho_bkp)
        _ajustar_permissoes_kea()
        _recarregar_servico("kea-dhcp4-server", preferir_reload=False)
        return 500, {
            "erro": "dhcp_falhou_rollback",
            "mensagem": f"Falha ao remover reserva ({str(e)[:160]}). Backup restaurado automaticamente.",
            "backup_restaurado": nome_bkp,
        }

    return 200, {
        "ok": True,
        "removida": {
            "hw_address": (removida.get("hw-address") or "").lower(),
            "ip_address": removida.get("ip-address") or "",
            "hostname": removida.get("hostname") or "",
        },
        "backup": nome_bkp,
        "estado": estado,
    }


def _dhcp_restaurar(dados):
    nome_backup = dados.get("backup", "")
    if not isinstance(nome_backup, str) or not NOME_BACKUP_VALIDO.match(nome_backup) or ".." in nome_backup:
        return 400, {"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}

    pasta = os.path.realpath(_dir_backup("dhcp"))
    caminho = os.path.realpath(os.path.join(pasta, nome_backup))
    if not caminho.startswith(pasta + os.sep) or not os.path.isfile(caminho):
        return 404, {"erro": "nao_encontrado", "mensagem": "Backup DHCP não encontrado."}

    bkp_seg_nome, bkp_seg_caminho = _criar_backup("dhcp", KEA_CONF)
    try:
        _restaurar_arquivo(KEA_CONF, caminho)
        estado = _validar_kea_e_recarregar()
    except Exception as e:
        _restaurar_arquivo(KEA_CONF, bkp_seg_caminho)
        _ajustar_permissoes_kea()
        _recarregar_servico("kea-dhcp4-server", preferir_reload=False)
        return 500, {
            "erro": "dhcp_restaurar_falhou",
            "mensagem": f"Falha ao restaurar configuração DHCP ({str(e)[:160]}). Estado anterior mantido.",
            "backup_seguranca": bkp_seg_nome,
        }

    return 200, {"ok": True, "backup": nome_backup, "estado": estado}


def _ler_netflow_env():
    cfg = dict(NETFLOW_PADRAO)
    if os.path.isfile(NETFLOW_ENV):
        with open(NETFLOW_ENV, encoding="utf-8", errors="replace") as f:
            for linha in f:
                limpa = linha.strip()
                if not limpa or limpa.startswith("#") or "=" not in limpa:
                    continue
                k, v = limpa.split("=", 1)
                k = k.strip()
                if k in cfg:
                    cfg[k] = v.strip().strip("'\"")
    return cfg


def _gravar_netflow_env(cfg):
    os.makedirs(os.path.dirname(NETFLOW_ENV), exist_ok=True)
    ordem = (
        "NETFLOW_INTERFACE",
        "NETFLOW_COLETOR",
        "NETFLOW_VERSAO",
        "NETFLOW_MAXLIFE",
        "NETFLOW_EXPINT",
        "NETFLOW_LIMIAR_MB",
    )
    with open(NETFLOW_ENV, "w", encoding="utf-8") as f:
        for k in ordem:
            f.write(f"{k}={cfg.get(k, NETFLOW_PADRAO[k])}\n")
    try:
        os.chmod(NETFLOW_ENV, 0o640)
    except OSError:
        pass


def _netflow_resumo(limite_raw=50):
    try:
        limite = max(10, min(int(limite_raw), 200))
    except (TypeError, ValueError):
        limite = 50

    cfg = _ler_netflow_env()
    try:
        limiar_mb = max(1, int(cfg.get("NETFLOW_LIMIAR_MB", 50)))
    except ValueError:
        limiar_mb = 50

    base = {
        "servicos": {
            "nfcapd": _estado_systemd("console-nfcapd"),
            "softflowd": _estado_systemd("console-softflowd"),
        },
        "config": {
            "interface": cfg["NETFLOW_INTERFACE"],
            "coletor": cfg["NETFLOW_COLETOR"],
            "versao": int(cfg["NETFLOW_VERSAO"]) if str(cfg["NETFLOW_VERSAO"]).isdigit() else 9,
            "maxlife": int(cfg["NETFLOW_MAXLIFE"]) if str(cfg["NETFLOW_MAXLIFE"]).isdigit() else 60,
            "expint": int(cfg["NETFLOW_EXPINT"]) if str(cfg["NETFLOW_EXPINT"]).isdigit() else 15,
            "limiar_mb": limiar_mb,
        },
        "backups": _listar_backups("netflow"),
        "fluxos": [],
        "top_talkers": [],
        "top_portas": [],
        "totais": {"fluxos": 0, "pacotes": 0, "bytes": 0},
        "alertas": [],
        "mensagem": "",
    }

    bin_nfdump = shutil.which("nfdump")
    arquivos = []
    if os.path.isdir(NETFLOW_DIR):
        arquivos = [
            f
            for f in os.listdir(NETFLOW_DIR)
            if f.startswith("nfcapd.") and not f.startswith("nfcapd.current")
        ]
    if not bin_nfdump or not arquivos:
        base["mensagem"] = "Aguardando primeira janela de fluxos (até 60s)"
        return 200, base

    r = _rodar([bin_nfdump, "-R", NETFLOW_DIR, "-q", "-o", "csv", "-c", str(limite)], timeout=15)
    if r.returncode != 0:
        base["mensagem"] = "Aguardando primeira janela de fluxos (até 60s)"
        return 200, base

    leitor = csv.reader(r.stdout.splitlines())
    cabecalho = next(leitor, None)
    if not cabecalho:
        base["mensagem"] = "Aguardando primeira janela de fluxos (até 60s)"
        return 200, base

    idx = {col.strip().lower(): i for i, col in enumerate(cabecalho)}
    proto_mapa = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6"}
    aliases = {
        "ts": ("firstseen", "ts"),
        "te": ("lastseen", "te"),
        "td": ("duration", "td"),
        "sa": ("srcaddr", "sa"),
        "da": ("dstaddr", "da"),
        "sp": ("srcport", "sp"),
        "dp": ("dstport", "dp"),
        "pr": ("proto", "pr"),
        "ipkt": ("packets", "ipkt"),
        "ibyt": ("bytes", "ibyt"),
    }
    col_map = {}
    for destino, opcoes in aliases.items():
        pos = next((idx[o] for o in opcoes if o in idx), None)
        if pos is not None:
            col_map[destino] = pos

    obrigatorias = ("ts", "td", "sa", "da", "sp", "dp", "pr", "ipkt", "ibyt")
    if not all(c in col_map for c in obrigatorias):
        base["mensagem"] = "Aguardando primeira janela de fluxos (até 60s)"
        return 200, base

    fluxos = []
    por_ip = {}
    por_porta = {}
    total_pacotes = 0
    total_bytes = 0
    max_col = max(col_map.values())

    for linha in leitor:
        if not linha or linha[0].strip().lower().startswith("summary"):
            break
        if len(linha) <= max_col:
            continue
        try:
            ipkt = int(linha[col_map["ipkt"]].strip())
            ibyt = int(linha[col_map["ibyt"]].strip())
        except ValueError:
            continue
        sa = linha[col_map["sa"]].strip()
        da = linha[col_map["da"]].strip()
        sp = linha[col_map["sp"]].strip()
        dp = linha[col_map["dp"]].strip()
        pr_raw = linha[col_map["pr"]].strip()
        pr = proto_mapa.get(pr_raw, pr_raw.upper())
        te_val = linha[col_map["te"]].strip() if "te" in col_map else ""
        item = {
            "ts": linha[col_map["ts"]].strip(),
            "te": te_val,
            "td": linha[col_map["td"]].strip(),
            "sa": sa,
            "da": da,
            "sp": sp,
            "dp": dp,
            "pr": pr,
            "ipkt": ipkt,
            "ibyt": ibyt,
        }
        fluxos.append(item)
        total_pacotes += ipkt
        total_bytes += ibyt

        t_ip = por_ip.setdefault(sa, {"ip": sa, "fluxos": 0, "pacotes": 0, "bytes": 0})
        t_ip["fluxos"] += 1
        t_ip["pacotes"] += ipkt
        t_ip["bytes"] += ibyt

        chave_p = (pr, dp)
        t_p = por_porta.setdefault(
            chave_p, {"protocolo": pr, "porta": dp, "fluxos": 0, "pacotes": 0, "bytes": 0}
        )
        t_p["fluxos"] += 1
        t_p["pacotes"] += ipkt
        t_p["bytes"] += ibyt

    top_talkers = sorted(por_ip.values(), key=lambda x: x["bytes"], reverse=True)[:10]
    top_portas = sorted(por_porta.values(), key=lambda x: x["bytes"], reverse=True)[:10]
    limiar_bytes = limiar_mb * 1024 * 1024
    alertas = [
        {
            "ip": t["ip"],
            "bytes": t["bytes"],
            "mb": round(t["bytes"] / (1024 * 1024), 2),
            "limiar_mb": limiar_mb,
            "mensagem": f"IP {t['ip']} excedeu o limiar de {limiar_mb} MB ({round(t['bytes'] / 1048576, 2)} MB).",
        }
        for t in top_talkers
        if t["bytes"] >= limiar_bytes
    ]

    base["fluxos"] = fluxos
    base["top_talkers"] = top_talkers
    base["top_portas"] = top_portas
    base["totais"] = {"fluxos": len(fluxos), "pacotes": total_pacotes, "bytes": total_bytes}
    base["alertas"] = alertas
    if not fluxos:
        base["mensagem"] = "Aguardando primeira janela de fluxos (até 60s)"
    return 200, base


def _netflow_aplicar_config(dados):
    try:
        versao = int(dados.get("versao"))
        maxlife = int(dados.get("maxlife"))
        limiar_mb = int(dados.get("limiar_mb"))
    except (TypeError, ValueError):
        return 400, {"erro": "parametro_invalido", "mensagem": "Versão, maxlife e limiar devem ser inteiros."}

    if versao not in (5, 9):
        return 400, {"erro": "versao_invalida", "mensagem": "Versão NetFlow permitida: 5 ou 9."}
    if not (15 <= maxlife <= 600):
        return 400, {"erro": "maxlife_invalido", "mensagem": "maxlife deve estar entre 15 e 600 segundos."}
    if not (1 <= limiar_mb <= 10000):
        return 400, {"erro": "limiar_invalido", "mensagem": "Limiar deve estar entre 1 e 10000 MB."}

    atual = _ler_netflow_env()
    novo = dict(atual)
    novo["NETFLOW_VERSAO"] = str(versao)
    novo["NETFLOW_MAXLIFE"] = str(maxlife)
    novo["NETFLOW_LIMIAR_MB"] = str(limiar_mb)

    nome_bkp, caminho_bkp = _criar_backup("netflow", NETFLOW_ENV)
    try:
        _gravar_netflow_env(novo)
        ok_rel, err_rel = _recarregar_servico("console-softflowd", preferir_reload=False)
        if not ok_rel:
            raise RuntimeError(f"restart console-softflowd falhou: {err_rel}")
        estado = _estado_systemd("console-softflowd")
        if estado["active_state"] != "active":
            raise RuntimeError(f"console-softflowd não permaneceu ativo ({estado['active_state']})")
    except Exception as e:
        _restaurar_arquivo(NETFLOW_ENV, caminho_bkp)
        _recarregar_servico("console-softflowd", preferir_reload=False)
        return 500, {
            "erro": "netflow_falhou_rollback",
            "mensagem": f"Falha ao aplicar configuração NetFlow ({str(e)[:160]}). Backup restaurado automaticamente.",
            "backup_restaurado": nome_bkp,
        }

    return 200, {
        "ok": True,
        "config": {"versao": versao, "maxlife": maxlife, "limiar_mb": limiar_mb},
        "backup": nome_bkp,
        "estado": estado,
    }


def _netflow_restaurar_config(dados):
    nome_backup = dados.get("backup", "")
    if not isinstance(nome_backup, str) or not NOME_BACKUP_VALIDO.match(nome_backup) or ".." in nome_backup:
        return 400, {"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}

    pasta = os.path.realpath(_dir_backup("netflow"))
    caminho = os.path.realpath(os.path.join(pasta, nome_backup))
    if not caminho.startswith(pasta + os.sep) or not os.path.isfile(caminho):
        return 404, {"erro": "nao_encontrado", "mensagem": "Backup NetFlow não encontrado."}

    bkp_seg_nome, bkp_seg_caminho = _criar_backup("netflow", NETFLOW_ENV)
    try:
        _restaurar_arquivo(NETFLOW_ENV, caminho)
        ok_rel, err_rel = _recarregar_servico("console-softflowd", preferir_reload=False)
        if not ok_rel:
            raise RuntimeError(f"restart console-softflowd falhou: {err_rel}")
        estado = _estado_systemd("console-softflowd")
        if estado["active_state"] != "active":
            raise RuntimeError(f"console-softflowd não permaneceu ativo ({estado['active_state']})")
    except Exception as e:
        _restaurar_arquivo(NETFLOW_ENV, bkp_seg_caminho)
        _recarregar_servico("console-softflowd", preferir_reload=False)
        return 500, {
            "erro": "netflow_restaurar_falhou",
            "mensagem": f"Falha ao restaurar NetFlow ({str(e)[:160]}). Estado anterior mantido.",
            "backup_seguranca": bkp_seg_nome,
        }

    return 200, {"ok": True, "backup": nome_backup, "estado": estado}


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
        elif parsed.path == "/dns/zonas":
            st, body = _dns_zonas()
            self._responder(st, body)
        elif parsed.path == "/dhcp/estado":
            st, body = _dhcp_estado()
            self._responder(st, body)
        elif parsed.path == "/netflow/resumo":
            qs = parse_qs(parsed.query)
            limite = (qs.get("limite") or ["50"])[0]
            st, body = _netflow_resumo(limite)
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
        elif parsed.path == "/dns/registro/adicionar":
            st, body = _dns_adicionar_registro(dados)
            self._responder(st, body)
        elif parsed.path == "/dns/registro/remover":
            st, body = _dns_remover_registro(dados)
            self._responder(st, body)
        elif parsed.path == "/dns/restaurar":
            st, body = _dns_restaurar_zona(dados)
            self._responder(st, body)
        elif parsed.path == "/dhcp/reserva/adicionar":
            st, body = _dhcp_adicionar_reserva(dados)
            self._responder(st, body)
        elif parsed.path == "/dhcp/reserva/remover":
            st, body = _dhcp_remover_reserva(dados)
            self._responder(st, body)
        elif parsed.path == "/dhcp/restaurar":
            st, body = _dhcp_restaurar(dados)
            self._responder(st, body)
        elif parsed.path == "/netflow/config/aplicar":
            st, body = _netflow_aplicar_config(dados)
            self._responder(st, body)
        elif parsed.path == "/netflow/config/restaurar":
            st, body = _netflow_restaurar_config(dados)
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
