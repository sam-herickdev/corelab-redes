"""Logs técnicos: leitura limitada via journalctl (somente leitura) ou arquivo legível."""

import os
import re
import subprocess

from django.conf import settings

from .erros import ErroConsole

MAX_LINHAS = 200
SEGREDO = re.compile(r"(?i)\b(pass(?:word)?|senha|token|secret)=\S+")
CONTROLE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def fontes():
    return [{"chave": k, "rotulo": v["rotulo"]} for k, v in settings.LOGS.items()]


def _tail_arquivo(caminho, n):
    with open(caminho, "rb") as f:
        f.seek(0, os.SEEK_END)
        restante, dados = f.tell(), b""
        while restante > 0 and dados.count(b"\n") <= n:
            leitura = min(65536, restante)
            restante -= leitura
            f.seek(restante)
            dados = f.read(leitura) + dados
    return dados.decode("utf-8", "replace").splitlines()[-n:]


def _journal(unidade, n):
    r = subprocess.run(
        ["journalctl", "-q", "-u", unidade, "-n", str(n), "--no-pager", "-o", "short-iso"],
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )
    if r.returncode != 0:
        raise OSError("journalctl falhou")
    return [l for l in r.stdout.splitlines() if not l.startswith("-- ")]


def consultar(chave, linhas, filtro=""):
    cfg = settings.LOGS.get(chave)
    if cfg is None:
        raise ErroConsole("Serviço de log desconhecido.", "log_servico")
    try:
        n = max(1, min(int(linhas), MAX_LINHAS))
    except (TypeError, ValueError):
        n = 50
    filtro = (filtro or "").strip()[:80].lower()
    busca = n * 5 if filtro else n  # lê mais linhas quando há filtro
    arquivo = cfg.get("arquivo")
    try:
        if arquivo and os.access(arquivo, os.R_OK):
            origem, bruto = arquivo, _tail_arquivo(arquivo, busca)
        elif cfg.get("unidade"):
            origem, bruto = f"journalctl -u {cfg['unidade']}", _journal(cfg["unidade"], busca)
        else:
            raise ErroConsole(
                "O arquivo de log não existe ou não é legível pelo console.", "log_indisponivel"
            )
    except (OSError, subprocess.SubprocessError) as e:
        raise ErroConsole("Não foi possível consultar o log no servidor.", "log_indisponivel") from e
    if filtro:
        bruto = [l for l in bruto if filtro in l.lower()]
    saida = [SEGREDO.sub(r"\1=***", CONTROLE.sub("", l))[:400] for l in bruto[-n:]]
    return {"servico": chave, "origem": origem, "limite": n, "linhas": saida}
