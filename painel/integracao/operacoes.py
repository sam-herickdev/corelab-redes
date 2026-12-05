"""Registro em memória das operações recentes (em andamento, concluída, falha)."""

import collections
import itertools
import logging
import threading
import time
from contextlib import contextmanager

from .erros import ErroConsole

log = logging.getLogger("painel.operacoes")
_trava = threading.Lock()
_ops = collections.deque(maxlen=300)
_ids = itertools.count(1)


class Operacao:
    def __init__(self, usuario, tipo, descricao):
        self.id = next(_ids)
        self.usuario, self.tipo, self.descricao = usuario, tipo, descricao
        self.estado, self.detalhe = "em_andamento", ""
        self.progresso = None  # 0-100 quando disponível
        self.inicio, self.fim = time.time(), None

    def atualizar(self, progresso=None, detalhe=None):
        if progresso is not None:
            self.progresso = round(progresso)
        if detalhe is not None:
            self.detalhe = detalhe

    def finalizar(self, estado, detalhe=""):
        self.estado, self.fim = estado, time.time()
        if detalhe:
            self.detalhe = detalhe

    def como_dict(self):
        return {
            "id": self.id,
            "tipo": self.tipo,
            "descricao": self.descricao,
            "estado": self.estado,
            "detalhe": self.detalhe,
            "progresso": self.progresso,
            "inicio": self.inicio,
            "fim": self.fim,
        }


@contextmanager
def registrar(usuario, tipo, descricao):
    """with registrar(user, 'ftp.upload', 'relatorio.pdf') as op: ..."""
    op = Operacao(usuario, tipo, descricao)
    with _trava:
        _ops.appendleft(op)
    try:
        yield op
    except ErroConsole as e:
        op.finalizar("falha", e.mensagem)
        raise
    except Exception:
        log.exception("erro inesperado em %s", tipo)
        op.finalizar("falha", "erro interno (consulte o log do serviço)")
        raise
    else:
        if op.estado == "em_andamento":
            op.finalizar("concluida")


def recentes(usuario, limite=15):
    with _trava:
        return [o.como_dict() for o in _ops if o.usuario == usuario][:limite]
