"""Estado dos serviços (systemd), teste de banner por protocolo e teste HTTP."""

import socket
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ESTADOS = {"active": "ativo", "inactive": "inativo", "failed": "falha"}
BANNER_ESPERADO = {"http": "HTTP/1.", "ftp": "220", "smtp": "220", "imap": "* OK", "ssh": "SSH-2.0"}


def agora_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _consultar_unidade(unidade):
    """Chama `systemctl show` com argumentos fixos (sem shell, sem entrada do usuário)."""
    r = subprocess.run(
        [
            "systemctl",
            "show",
            unidade,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "--no-pager",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if r.returncode != 0:
        raise OSError("systemctl retornou erro")
    return dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)


def estado_servico(unidades):
    """Retorna ativo | inativo | falha | desconhecido. Prioriza a primeira unidade loaded que esteja active."""
    try:
        fallback = None
        for unidade in unidades:
            dados = _consultar_unidade(unidade)
            if dados.get("LoadState") != "loaded":
                continue
            ativo = dados.get("ActiveState", "")
            item = {
                "unidade": unidade,
                "estado": ESTADOS.get(ativo, "desconhecido"),
                "detalhe": f'{ativo} ({dados.get("SubState", "?")})',
            }
            if ativo == "active":
                return item
            if fallback is None:
                fallback = item
        if fallback is not None:
            return fallback
        return {"unidade": unidades[0], "estado": "desconhecido", "detalhe": "unidade não encontrada"}
    except (OSError, subprocess.SubprocessError):
        return {"unidade": unidades[0], "estado": "desconhecido", "detalhe": "falha ao consultar o systemd"}


def teste_protocolo(host, porta, proto, timeout=3, servico_ativo=None):
    """Conecta, mede o tempo e confere o banner. Não autentica nem envia dados úteis."""
    t0 = time.perf_counter()
    resultado = {"porta": porta, "instante": agora_iso(), "ok": False, "ms": None, "banner": ""}
    if proto == "dhcp":
        resultado["ms"] = 0.0
        if servico_ativo:
            resultado["ok"] = True
            resultado["banner"] = "UDP/67 (serviço ativo)"
        else:
            resultado["erro"] = "serviço inativo"
        return resultado
    if proto == "netflow":
        resultado["ms"] = 0.0
        if servico_ativo:
            resultado["ok"] = True
            resultado["banner"] = "UDP/2055 (coletor ativo)"
        else:
            resultado["erro"] = "coletor inativo"
        return resultado
    try:
        with socket.create_connection((host, porta), timeout=timeout) as s:
            s.settimeout(timeout)
            if proto == "dns":
                resultado["ms"] = round((time.perf_counter() - t0) * 1000, 1)
                resultado["banner"] = "TCP/53 aberto"
                resultado["ok"] = True
                return resultado
            if proto == "http":
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            banner = s.recv(512).decode("latin-1", "replace").strip().splitlines()
            resultado["ms"] = round((time.perf_counter() - t0) * 1000, 1)
            resultado["banner"] = (banner[0] if banner else "")[:120]
            resultado["ok"] = resultado["banner"].startswith(BANNER_ESPERADO[proto])
            if proto in ("ftp", "smtp"):
                s.sendall(b"QUIT\r\n")
            elif proto == "imap":
                s.sendall(b"a1 LOGOUT\r\n")
    except OSError as e:
        resultado["erro"] = e.__class__.__name__
    return resultado


def medir_http(url, timeout=5):
    """GET simples medindo a duração total (DNS + conexão + resposta)."""
    t0 = time.perf_counter()
    resp = {"url": url, "instante": agora_iso(), "codigo": None, "duracao_ms": None, "erro": None}
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=timeout) as r:
            r.read()
            resp["codigo"] = r.status
    except urllib.error.HTTPError as e:  # 4xx/5xx: houve resposta, só não foi sucesso
        resp["codigo"] = e.code
    except (urllib.error.URLError, OSError) as e:
        resp["erro"] = getattr(e, "reason", e).__class__.__name__
    resp["duracao_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return resp
