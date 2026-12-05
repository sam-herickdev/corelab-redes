"""Perfis e autorização no BACKEND. Esconder um botão na tela não protege nada."""

from functools import wraps

from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import urlencode

PAPEIS = ("administrador", "operador", "leitor")


def papel(user):
    if not user.is_authenticated:
        return None
    if user.is_superuser:
        return "administrador"
    nomes = set(user.groups.values_list("name", flat=True))
    return next((p for p in PAPEIS if p in nomes), None)


def contas_permitidas(user):
    """Chaves das contas de e-mail que o usuário pode abrir (administrador: todas)."""
    if papel(user) == "administrador":
        return list(settings.CONTAS_EMAIL)
    concedidas = user.contas_email.values_list("conta", flat=True)
    return [c for c in concedidas if c in settings.CONTAS_EMAIL]


def contexto(request):
    """Variáveis disponíveis em todos os templates (apenas para exibição)."""
    u = getattr(request, "user", None)
    if u is None or not u.is_authenticated:
        return {"servidor": settings.SERVIDOR}
    return {
        "servidor": settings.SERVIDOR,
        "papel": papel(u),
        "pode": {
            "arquivo": u.has_perm("painel.enviar_arquivo"),
            "email": u.has_perm("painel.enviar_email"),
            "hostname": u.has_perm("painel.alterar_hostname"),
        },
    }


def _api(request):
    return request.path.startswith("/api/")


def exige(permissao=None):
    """Exige sessão válida, um perfil e (opcionalmente) a permissão da operação."""

    def decorador(view):
        @wraps(view)
        def interno(request, *args, **kwargs):
            u = request.user
            if not u.is_authenticated:
                if _api(request):
                    return JsonResponse(
                        {"erro": "sessao_expirada", "mensagem": "Sessão expirada. Entre novamente."},
                        status=401,
                    )
                params = {"next": request.get_full_path()}
                if request.COOKIES.get(settings.SESSION_COOKIE_NAME):
                    params["expirada"] = "1"  # havia cookie de sessão, mas não vale mais
                return redirect(f"{reverse('login')}?{urlencode(params)}")
            if papel(u) is None or (permissao and not u.has_perm(permissao)):
                if _api(request):
                    return JsonResponse(
                        {"erro": "negado", "mensagem": "Seu perfil não permite esta operação."}, status=403
                    )
                return render(request, "painel/403.html", status=403)
            return view(request, *args, **kwargs)

        return interno

    return decorador
