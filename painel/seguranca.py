"""Rate limiting thread-safe em memória para tentativas de login."""

from collections import deque
import threading
import time

from django.conf import settings

_trava = threading.Lock()
_falhas_par = {}
_bloqueio_par = {}
_falhas_ip = {}
_bloqueio_ip = {}


def obter_ip_cliente(request):
    """Extrai o IP do cliente; só confia em X-Forwarded-For quando HTTPS/proxy está ativo."""
    if getattr(settings, "HTTPS", False):
        xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if xff:
            primeiro = xff.split(",")[0].strip()
            if primeiro:
                return primeiro
    return request.META.get("REMOTE_ADDR", "") or "desconhecido"


def _normalizar_usuario(username):
    return (username or "").strip().lower()[:150]


def _podar_fila(fila, limite_inferior):
    while fila and fila[0] < limite_inferior:
        fila.popleft()


def _limpar_bloqueios_expirados(agora):
    for tabela in (_bloqueio_par, _bloqueio_ip):
        expirados = [k for k, ate in tabela.items() if ate <= agora]
        for k in expirados:
            del tabela[k]


def esta_bloqueado(ip, username):
    """Retorna True se o par (ip, usuario) ou o IP isolado estiver temporariamente bloqueado."""
    chave_par = (ip, _normalizar_usuario(username))
    agora = time.monotonic()
    with _trava:
        _limpar_bloqueios_expirados(agora)
        return _bloqueio_par.get(chave_par, 0.0) > agora or _bloqueio_ip.get(ip, 0.0) > agora


def registrar_falha(ip, username):
    """Registra falha de autenticação e aplica bloqueio se atingir o limite na janela."""
    chave_par = (ip, _normalizar_usuario(username))
    agora = time.monotonic()
    janela = settings.LOGIN_JANELA_SEGUNDOS
    limite_par = settings.LOGIN_MAX_TENTATIVAS
    limite_ip = limite_par * 2
    bloqueio = settings.LOGIN_BLOQUEIO_SEGUNDOS
    corte = agora - janela

    with _trava:
        _limpar_bloqueios_expirados(agora)

        fila_par = _falhas_par.setdefault(chave_par, deque())
        _podar_fila(fila_par, corte)
        fila_par.append(agora)
        if len(fila_par) >= limite_par:
            _bloqueio_par[chave_par] = agora + bloqueio

        fila_ip = _falhas_ip.setdefault(ip, deque())
        _podar_fila(fila_ip, corte)
        fila_ip.append(agora)
        if len(fila_ip) >= limite_ip:
            _bloqueio_ip[ip] = agora + bloqueio


def limpar_falhas(ip, username):
    """Remove o histórico de falhas do par (ip, usuario) após login bem-sucedido."""
    chave_par = (ip, _normalizar_usuario(username))
    with _trava:
        _falhas_par.pop(chave_par, None)
        _bloqueio_par.pop(chave_par, None)
