"""Coletor em segundo plano: CPU, memória, disco, uptime, estados e latência HTTP.

O histórico fica apenas em memória (permitido na Parte 1). Por isso o gunicorn
roda com 1 worker: vários processos teriam históricos diferentes.
"""

import collections
import logging
import os
import threading
import time

import psutil
from django.conf import settings

from . import servicos

log = logging.getLogger("painel.coletor")
_trava = threading.Lock()
_amostras = collections.deque(maxlen=180)  # 180 x 5 s = 15 min
_latencias = collections.deque(maxlen=60)  # 60 x 15 s = 15 min
_estado = {"ultima": None, "servicos": [], "http": None}
_iniciado = False


def _sistema_de_arquivos(caminho):
    """Identifica dispositivo e ponto de montagem que contém `caminho`."""
    melhor = None
    for p in psutil.disk_partitions(all=False):
        if caminho == p.mountpoint or caminho.startswith(p.mountpoint.rstrip("/") + "/"):
            if melhor is None or len(p.mountpoint) > len(melhor.mountpoint):
                melhor = p
    return {
        "dispositivo": melhor.device if melhor else "?",
        "tipo": melhor.fstype if melhor else "?",
        "montagem": melhor.mountpoint if melhor else "?",
    }


def _disco(rotulo, caminho):
    try:
        u = psutil.disk_usage(caminho)
    except OSError:
        return {"rotulo": rotulo, "caminho": caminho, "erro": True}
    return {
        "rotulo": rotulo,
        "caminho": caminho,
        "total": u.total,
        "usado": u.used,
        "pct": u.percent,
        **_sistema_de_arquivos(caminho),
    }


def coletar_amostra():
    """CPU = uso médio de todos os núcleos entre duas leituras consecutivas.
    Memória usada = total - disponível (mesmo critério do `free`)."""
    mem = psutil.virtual_memory()
    usada = mem.total - mem.available
    return {
        "coletado_em": time.time(),
        "cpu_pct": psutil.cpu_percent(interval=None),
        "mem": {"total": mem.total, "usada": usada, "pct": round(usada * 100 / mem.total, 1)},
        "discos": [_disco("Sistema (/)", "/"), _disco("Arquivos", settings.DISCO_ARQUIVOS)],
        "uptime_s": int(time.time() - psutil.boot_time()),
        "carga": [round(x, 2) for x in os.getloadavg()],
    }


def _verificar_servicos(com_protocolo):
    anteriores = {s["chave"]: s for s in _estado["servicos"]}
    saida = []
    for cfg in settings.SERVICOS:
        item = {
            "chave": cfg["chave"],
            "rotulo": cfg["rotulo"],
            "aba": cfg["aba"],
            "porta": cfg["porta"],
            **servicos.estado_servico(cfg["unidades"]),
            "verificado_em": time.time(),
        }
        if com_protocolo or cfg["chave"] not in anteriores:
            item["teste"] = servicos.teste_protocolo(
                settings.SERVIDOR["ip"],
                cfg["porta"],
                cfg["proto"],
                servico_ativo=(item["estado"] == "ativo"),
            )
            item["teste_em"] = time.time()
        else:
            item["teste"], item["teste_em"] = (
                anteriores[cfg["chave"]]["teste"],
                anteriores[cfg["chave"]]["teste_em"],
            )
        saida.append(item)
    return saida


def _laco():
    psutil.cpu_percent(interval=None)  # a primeira leitura é sempre 0.0: descartada
    ciclo = 0
    ciclos_http = max(1, settings.INTERVALO_HTTP // settings.INTERVALO_COLETA)
    ciclos_proto = max(1, settings.INTERVALO_PROTOCOLOS // settings.INTERVALO_COLETA)
    while True:
        inicio = time.monotonic()
        try:
            amostra = coletar_amostra()
            lista = _verificar_servicos(ciclo % ciclos_proto == 0)
            http = servicos.medir_http(settings.HTTP_URL_TESTE) if ciclo % ciclos_http == 0 else None
            with _trava:
                _amostras.append(
                    {"t": amostra["coletado_em"], "cpu": amostra["cpu_pct"], "mem": amostra["mem"]["pct"]}
                )
                _estado["ultima"], _estado["servicos"] = amostra, lista
                if http:
                    _estado["http"] = {**http, "ponto": f"Debian (backend) → {http['url']}"}
                    _latencias.append(
                        {"t": time.time(), "ms": http["duracao_ms"], "ok": http["codigo"] == 200}
                    )
        except Exception:  # o coletor nunca pode morrer
            log.exception("falha na coleta")
        ciclo += 1
        time.sleep(max(0.5, settings.INTERVALO_COLETA - (time.monotonic() - inicio)))


def iniciar_coletor():
    global _iniciado
    if _iniciado:
        return
    _iniciado = True
    threading.Thread(target=_laco, name="coletor", daemon=True).start()
    log.info("coletor iniciado (intervalo %ss)", settings.INTERVALO_COLETA)


def atualizar_servicos_agora():
    """Força atualização imediata do estado e banner dos serviços após uma operação."""
    try:
        lista = _verificar_servicos(com_protocolo=True)
        with _trava:
            _estado["servicos"] = lista
    except Exception:
        log.exception("falha ao atualizar serviços após operação")


def instantaneo():
    """Cópia consistente do estado atual para a API."""
    with _trava:
        ultima, lista, http = _estado["ultima"], list(_estado["servicos"]), _estado["http"]
        hist = list(_amostras)
        lat = list(_latencias)
    agora = time.time()
    idade = None if ultima is None else round(agora - ultima["coletado_em"], 1)
    return {
        "servidor": settings.SERVIDOR,
        "coleta": {
            "idade_s": idade,
            "intervalo_s": settings.INTERVALO_COLETA,
            "desatualizado": idade is None or idade > 3 * settings.INTERVALO_COLETA,
            "coletado_em": ultima["coletado_em"] if ultima else None,
        },
        "metricas": ultima,
        "http": http,
        "servicos": lista,
        "historico": {
            "cpu": [[a["t"], a["cpu"]] for a in hist],
            "mem": [[a["t"], a["mem"]] for a in hist],
            "http": [[l["t"], l["ms"]] for l in lat],
        },
        "agora": agora,
    }
