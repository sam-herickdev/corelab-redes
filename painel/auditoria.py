"""Serviço de auditoria persistente com sanitização de dados sensíveis."""

import logging
import uuid

from .models import RegistroAuditoria
from .seguranca import obter_ip_cliente

log = logging.getLogger("painel.auditoria")

CHAVES_SENSIVEIS = (
    "senha",
    "password",
    "token",
    "secret",
    "chave",
    "key",
    "corpo",
    "body",
    "passphrase",
)


def _eh_chave_sensivel(chave):
    nome = str(chave).strip().lower()
    return any(termo in nome for termo in CHAVES_SENSIVEIS)


def sanitizar_dados(valor, profundidade=0):
    """Remove ou mascara recursivamente chaves sensíveis e garante compatibilidade JSON."""
    if profundidade > 6:
        return "[truncado]"
    if isinstance(valor, dict):
        saida = {}
        for k, v in valor.items():
            chave_str = str(k)[:80]
            if _eh_chave_sensivel(chave_str):
                saida[chave_str] = "[ocultado]"
            else:
                saida[chave_str] = sanitizar_dados(v, profundidade + 1)
        return saida
    if isinstance(valor, (list, tuple, set)):
        return [sanitizar_dados(item, profundidade + 1) for item in list(valor)[:50]]
    if isinstance(valor, (bool, int, float)) or valor is None:
        return valor
    return str(valor)[:400]


def registrar_auditoria(
    request=None,
    *,
    usuario=None,
    usuario_nome="",
    perfil="",
    recurso="",
    acao="",
    resultado="sucesso",
    correlacao="",
    detalhes=None,
):
    """Persiste um evento na trilha de auditoria sem nunca interromper o fluxo principal."""
    from .permissoes import papel

    try:
        if usuario is None and request is not None:
            u = getattr(request, "user", None)
            if u is not None and u.is_authenticated:
                usuario = u

        nome_final = usuario_nome or (usuario.username if usuario is not None else "anonimo")
        perfil_final = perfil or (papel(usuario) if usuario is not None else "") or ""
        correlacao_final = (str(correlacao) if correlacao else uuid.uuid4().hex[:12])[:64]
        ip_origem = obter_ip_cliente(request) if request is not None else ""
        detalhes_limpos = sanitizar_dados(detalhes) if detalhes is not None else {}
        if not isinstance(detalhes_limpos, dict):
            detalhes_limpos = {"valor": detalhes_limpos}

        return RegistroAuditoria.objects.create(
            usuario=usuario if (usuario is not None and getattr(usuario, "is_authenticated", False)) else None,
            usuario_nome=str(nome_final)[:150],
            perfil=str(perfil_final)[:32],
            recurso=str(recurso)[:80],
            acao=str(acao)[:80],
            resultado=str(resultado)[:32],
            correlacao=correlacao_final,
            ip_origem=str(ip_origem)[:64],
            detalhes=detalhes_limpos,
        )
    except Exception:
        log.exception("falha ao persistir registro de auditoria (%s.%s)", recurso, acao)
        return None
