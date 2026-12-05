from django.contrib.auth import views as auth_views
from django.urls import path

from . import views as v

urlpatterns = [
    path("login/", v.Entrar.as_view(), name="login"),
    path("sair/", auth_views.LogoutView.as_view(next_page="/login/?saiu=1"), name="sair"),
    path("", v.pagina_visao_geral, name="visao-geral"),
    path("servicos/", v.pagina_servicos, name="servicos"),
    path("arquivos/", v.pagina_arquivos, name="arquivos"),
    path("arquivos/baixar/<str:nome>/", v.pagina_arquivo_baixar, name="arquivo-baixar"),
    path("email/", v.pagina_email, name="email"),
    path("ssh/", v.pagina_ssh, name="ssh"),
    path("logs/", v.pagina_logs, name="logs"),
    # API JSON (usada pelo JavaScript das páginas)
    path("api/visao-geral/", v.api_visao_geral),
    path("api/http/testar/", v.api_http_testar),
    path("api/operacoes/", v.api_operacoes),
    path("api/arquivos/", v.api_arquivos_listar),
    path("api/arquivos/enviar/", v.api_arquivos_enviar),
    path("api/arquivos/<str:nome>/integridade/", v.api_arquivo_integridade),
    path("api/email/mensagens/", v.api_email_mensagens),
    path("api/email/mensagem/", v.api_email_mensagem),
    path("api/email/enviar/", v.api_email_enviar),
    path("api/ssh/identificar/", v.api_ssh_identificar),
    path("api/ssh/hostname/", v.api_ssh_hostname),
    path("api/ssh/hostname/alterar/", v.api_ssh_hostname_alterar),
    path("api/ssh/hostname/restaurar/", v.api_ssh_hostname_restaurar),
    path("api/logs/", v.api_logs),
]
