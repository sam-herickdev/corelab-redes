"""Backend do console: páginas e API JSON. Cada rota declara a permissão exigida."""

import time

from django.conf import settings
from django.contrib.auth import views as auth_views
from django.http import FileResponse, HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from . import seguranca
from .integracao import correio, ftp, logs, metricas, operacoes, servicos, ssh
from .integracao.erros import ErroConsole
from .models import AlteracaoHostname
from .permissoes import contas_permitidas, exige

SUFIXOS_502 = (
    "_indisponivel",
    "_recusado",
    "_hostkey",
    "_auth",
    "_config",
    "_comando",
    "_remetente",
    "_destinatarios",
    "_dados",
)


def _status(codigo):
    if codigo.startswith("nao_encontrad"):
        return 404
    if codigo.endswith(SUFIXOS_502) or codigo == "copia":
        return 502  # falha no serviço de trás (FTP, SMTP, IMAP, SSH...), não no pedido
    return 400


def _erro(e):
    return JsonResponse({"erro": e.codigo, "mensagem": e.mensagem}, status=_status(e.codigo))


def _negar():
    return JsonResponse({"erro": "negado", "mensagem": "Seu perfil não permite esta operação."}, status=403)


def _usuario(request):
    return request.user.username


# --- Sessão e páginas -------------------------------------------------------------
class Entrar(auth_views.LoginView):
    template_name = "painel/login.html"
    redirect_authenticated_user = True

    def post(self, request, *args, **kwargs):
        ip = seguranca.obter_ip_cliente(request)
        username = request.POST.get("username", "")
        if seguranca.esta_bloqueado(ip, username):
            form = self.get_form_class()(request)
            contexto = self.get_context_data(
                form=form,
                erro_bloqueio="Muitas tentativas de login. Aguarde alguns minutos e tente novamente.",
            )
            return self.render_to_response(contexto, status=429)
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        ip = seguranca.obter_ip_cliente(self.request)
        seguranca.limpar_falhas(ip, form.get_user().username)
        resposta = super().form_valid(form)
        agora = time.time()
        self.request.session["sessao_inicio"] = agora
        self.request.session["sessao_ultima_atividade"] = agora
        return resposta

    def form_invalid(self, form):
        ip = seguranca.obter_ip_cliente(self.request)
        seguranca.registrar_falha(ip, self.request.POST.get("username", ""))
        return super().form_invalid(form)


@exige()
def pagina_visao_geral(request):
    return render(request, "painel/visao_geral.html", {"pagina": "visao-geral"})


@exige()
def pagina_servicos(request):
    return render(
        request,
        "painel/servicos.html",
        {
            "pagina": "servicos",
            "url_site": settings.HTTP_URL_TESTE,
            "url_arquivos": settings.HTTP_URL_ARQUIVOS,
        },
    )


@exige()
def pagina_arquivos(request):
    return render(
        request,
        "painel/arquivos.html",
        {
            "pagina": "arquivos",
            "extensoes": ", ".join(sorted(settings.ARQUIVOS_EXTENSOES)),
            "limite_mb": settings.ARQUIVOS_TAMANHO_MAX // (1024 * 1024),
        },
    )


@exige()
def pagina_email(request):
    contas = correio.contas_publicas(contas_permitidas(request.user))
    return render(request, "painel/email.html", {"pagina": "email", "contas": contas})


@exige()
def pagina_ssh(request):
    return render(request, "painel/ssh.html", {"pagina": "ssh"})


@exige()
def pagina_logs(request):
    return render(request, "painel/logs.html", {"pagina": "logs", "fontes": logs.fontes()})


# --- Visão geral, HTTP e operações ----------------------------------------------------
@exige()
@require_GET
def api_visao_geral(request):
    dados = metricas.instantaneo()
    dados["operacoes"] = operacoes.recentes(_usuario(request))
    return JsonResponse(dados)


@exige()
@require_GET
def api_http_testar(request):
    with operacoes.registrar(_usuario(request), "http.teste", settings.HTTP_URL_TESTE) as op:
        r = servicos.medir_http(settings.HTTP_URL_TESTE)
        r["ponto"] = f"Debian (backend) → {r['url']}"
        op.atualizar(
            detalhe=f"HTTP {r['codigo']} em {r['duracao_ms']} ms" if r["codigo"] else f"erro: {r['erro']}"
        )
    return JsonResponse(r)


@exige()
@require_GET
def api_operacoes(request):
    return JsonResponse({"operacoes": operacoes.recentes(_usuario(request))})


# --- Arquivos (FTP) ----------------------------------------------------------------
@exige()
@require_GET
def api_arquivos_listar(request):
    try:
        return JsonResponse({"arquivos": ftp.listar(), "publicacao": settings.HTTP_URL_ARQUIVOS})
    except ErroConsole as e:
        return _erro(e)


@exige("painel.enviar_arquivo")
@require_POST
def api_arquivos_enviar(request):
    arq = request.FILES.get("arquivo")
    if arq is None:
        return JsonResponse({"erro": "arquivo", "mensagem": "Selecione um arquivo."}, status=400)
    try:
        with operacoes.registrar(_usuario(request), "ftp.upload", arq.name[:80]) as op:
            if arq.size == 0 or arq.size > settings.ARQUIVOS_TAMANHO_MAX:
                raise ErroConsole(
                    f"Tamanho inválido: use de 1 byte a {settings.ARQUIVOS_TAMANHO_MAX // 1048576} MB.",
                    "tamanho",
                )
            nome = ftp.validar_nome(ftp.normalizar_nome(arq.name))
            sha_local = ftp.sha256_arquivo(arq)
            op.atualizar(0, "enviando ao vsftpd")
            envio = ftp.enviar(nome, arq, arq.size, op.atualizar)
            op.atualizar(100, "conferindo integridade")
            integ = ftp.conferir_integridade(nome, sha_local)
            if integ["ftp_igual_local"] is False:
                raise ErroConsole(
                    "Integridade divergente: o arquivo recuperado difere do enviado.", "integridade"
                )
            op.atualizar(
                detalhe="íntegro" if integ["integro"] else "enviado; publicação HTTP não confirmada"
            )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse(
        {
            "nome": nome,
            "tamanho": arq.size,
            "resposta_ftp": envio["resposta"],
            "substituiu": envio["substituiu"],
            "integridade": integ,
            "url": ftp.url_publicada(nome),
        }
    )


@exige()
@require_GET
def pagina_arquivo_baixar(request, nome):
    try:
        with operacoes.registrar(_usuario(request), "ftp.download", nome[:80]):
            temporario = ftp.baixar(nome)
    except ErroConsole as e:
        return HttpResponse(e.mensagem, status=_status(e.codigo), content_type="text/plain; charset=utf-8")
    return FileResponse(temporario, as_attachment=True, filename=nome)


@exige()
@require_GET
def api_arquivo_integridade(request, nome):
    try:
        ftp.validar_nome(nome, checar_extensao=False)
        with operacoes.registrar(_usuario(request), "ftp.integridade", nome):
            return JsonResponse(ftp.conferir_integridade(nome))
    except ErroConsole as e:
        return _erro(e)


# --- E-mail (SMTP/IMAP) ---------------------------------------------------------------
@exige()
@require_GET
def api_email_mensagens(request):
    conta = request.GET.get("conta", "")
    if conta not in contas_permitidas(request.user):
        return _negar()
    try:
        return JsonResponse(correio.listar(conta, request.GET.get("pasta", "INBOX")))
    except ErroConsole as e:
        return _erro(e)


@exige()
@require_GET
def api_email_mensagem(request):
    conta = request.GET.get("conta", "")
    if conta not in contas_permitidas(request.user):
        return _negar()
    try:
        return JsonResponse(
            correio.ler(conta, request.GET.get("pasta", "INBOX"), request.GET.get("uid", ""))
        )
    except ErroConsole as e:
        return _erro(e)


@exige("painel.enviar_email")
@require_POST
def api_email_enviar(request):
    conta, p = request.POST.get("conta", ""), request.POST
    if conta not in contas_permitidas(request.user):
        return _negar()
    try:
        with operacoes.registrar(
            _usuario(request), "email.enviar", f"{conta} → {p.get('para', '')[:60]}"
        ) as op:
            r = correio.enviar_e_arquivar(
                conta, p.get("para"), p.get("assunto"), p.get("corpo"), p.get("em_resposta")
            )
            if not r["copia"]["ok"]:
                op.finalizar(
                    "falha", "SMTP aceitou a mensagem, mas a cópia em Enviados falhou (não reenviar)"
                )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse(r)


# --- SSH --------------------------------------------------------------------------------
@exige()
@require_GET
def api_ssh_identificar(request):
    try:
        with operacoes.registrar(_usuario(request), "ssh.identificar", "usuário e servidor"):
            return JsonResponse(ssh.executar("identificar"))
    except ErroConsole as e:
        return _erro(e)


@exige()
@require_GET
def api_ssh_hostname(request):
    try:
        estatico, arquivo = ssh.hostname_estatico()
    except ErroConsole as e:
        return _erro(e)
    todos = AlteracaoHostname.objects.order_by("-criado_em")
    return JsonResponse(
        {
            "estatico": estatico,
            "arquivo": arquivo,
            "pendente": todos.filter(restaurado_em__isnull=True)
            .values("original", "alterado_para", "criado_em")
            .first(),
            "historico": list(todos.values("original", "alterado_para", "criado_em", "restaurado_em")[:5]),
        }
    )


@exige("painel.alterar_hostname")
@require_POST
def api_ssh_hostname_alterar(request):
    try:
        novo = ssh.validar_hostname(request.POST.get("nome", "").strip().lower())
        with operacoes.registrar(_usuario(request), "ssh.hostname", f"definir {novo}") as op:
            if AlteracaoHostname.objects.filter(restaurado_em__isnull=True).exists():
                raise ErroConsole(
                    "Já existe uma alteração pendente: restaure o nome original antes.", "pendente"
                )
            anterior, _ = ssh.hostname_estatico()
            if anterior == novo:
                raise ErroConsole("O nome informado já é o nome atual do servidor.", "igual")
            registro = AlteracaoHostname.objects.create(
                usuario=request.user, original=anterior, alterado_para=novo
            )
            try:
                ssh.executar("hostname-definir", novo)
            except ErroConsole:
                registro.delete()
                raise
            atual, arquivo = ssh.hostname_estatico()
            op.atualizar(detalhe=f"{anterior} → {atual}")
            if atual != novo:
                raise ErroConsole(
                    "O comando foi aceito, mas o nome lido de volta não confere.", "hostname_divergente"
                )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"anterior": anterior, "atual": atual, "arquivo": arquivo, "confirmado": True})


@exige("painel.alterar_hostname")
@require_POST
def api_ssh_hostname_restaurar(request):
    pendente = AlteracaoHostname.objects.filter(restaurado_em__isnull=True).order_by("-criado_em").first()
    if pendente is None:
        return JsonResponse(
            {"erro": "nada", "mensagem": "Não há alteração pendente para restaurar."}, status=409
        )
    try:
        with operacoes.registrar(_usuario(request), "ssh.hostname", f"restaurar {pendente.original}") as op:
            ssh.executar("hostname-definir", pendente.original)
            atual, arquivo = ssh.hostname_estatico()
            if atual != pendente.original:
                raise ErroConsole("O nome lido de volta não confere com o original.", "hostname_divergente")
            pendente.restaurado_em = timezone.now()
            pendente.save(update_fields=["restaurado_em"])
            op.atualizar(detalhe=f"{pendente.alterado_para} → {atual}")
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse(
        {"anterior": pendente.alterado_para, "atual": atual, "arquivo": arquivo, "confirmado": True}
    )


# --- Logs --------------------------------------------------------------------------------
@exige()
@require_GET
def api_logs(request):
    try:
        return JsonResponse(
            logs.consultar(
                request.GET.get("servico", ""), request.GET.get("linhas", 50), request.GET.get("filtro", "")
            )
        )
    except ErroConsole as e:
        return _erro(e)
