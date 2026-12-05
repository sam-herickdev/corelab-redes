"""Middleware de controle de sessão: expiração absoluta e por inatividade."""

import time

from django.conf import settings
from django.contrib.auth import logout
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse


class ControleSessaoMiddleware:
    """Aplica teto absoluto e inatividade real sem que o polling renove a sessão."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            agora = time.time()
            inicio = request.session.get("sessao_inicio")
            ultima = request.session.get("sessao_ultima_atividade")
            if inicio is None:
                inicio = agora
                request.session["sessao_inicio"] = inicio
            if ultima is None:
                ultima = agora
                request.session["sessao_ultima_atividade"] = ultima

            excedeu_absoluto = (agora - inicio) > settings.SESSAO_ABSOLUTA_SEGUNDOS
            excedeu_inatividade = (agora - ultima) > settings.SESSAO_INATIVIDADE_SEGUNDOS
            if excedeu_absoluto or excedeu_inatividade:
                logout(request)
                if request.path.startswith("/api/"):
                    return JsonResponse(
                        {
                            "erro": "sessao_expirada",
                            "mensagem": "Sessão expirada. Faça login novamente.",
                        },
                        status=401,
                    )
                return redirect(f"{reverse('login')}?expirada=1")

            eh_polling = (
                request.headers.get("X-Console-Polling") == "1"
                or request.GET.get("polling") == "1"
            )
            if not eh_polling:
                request.session["sessao_ultima_atividade"] = agora

        return self.get_response(request)
