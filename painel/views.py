"""Backend do console: páginas e API JSON. Cada rota declara a permissão exigida."""

import json
import math
import re
import time
import uuid

from django.conf import settings
from django.contrib.auth import get_user_model, logout as auth_logout, views as auth_views
from django.contrib.auth.models import Group, Permission
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q, Sum
from django.http import FileResponse, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from . import auditoria, executor, seguranca
from .integracao import agente, correio, ftp, logs, metricas, operacoes, servicos, ssh, vdi
from .integracao.erros import ErroConsole
from .models import AlteracaoHostname, ContaAutorizada, InstanciaVDI, RegistroAuditoria, TarefaOperacional
from .permissoes import PAPEIS, contas_permitidas, exige, papel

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
    if codigo == "conflito":
        return 409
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
            auditoria.registrar_auditoria(
                request=request,
                usuario_nome=username or "anonimo",
                recurso="autenticacao",
                acao="login",
                resultado="bloqueado",
            )
            form = self.get_form_class()(request)
            contexto = self.get_context_data(
                form=form,
                erro_bloqueio="Muitas tentativas de login. Aguarde alguns minutos e tente novamente.",
            )
            return self.render_to_response(contexto, status=429)
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        ip = seguranca.obter_ip_cliente(self.request)
        usuario = form.get_user()
        seguranca.limpar_falhas(ip, usuario.username)
        resposta = super().form_valid(form)
        agora = time.time()
        self.request.session["sessao_inicio"] = agora
        self.request.session["sessao_ultima_atividade"] = agora
        auditoria.registrar_auditoria(
            request=self.request,
            usuario=usuario,
            recurso="autenticacao",
            acao="login",
            resultado="sucesso",
        )
        return resposta

    def form_invalid(self, form):
        ip = seguranca.obter_ip_cliente(self.request)
        username = self.request.POST.get("username", "")
        seguranca.registrar_falha(ip, username)
        auditoria.registrar_auditoria(
            request=self.request,
            usuario_nome=username or "anonimo",
            recurso="autenticacao",
            acao="login",
            resultado="falha",
        )
        return super().form_invalid(form)


@require_POST
def sair(request):
    if request.user.is_authenticated:
        auditoria.registrar_auditoria(
            request=request,
            recurso="autenticacao",
            acao="logout",
            resultado="sucesso",
        )
    auth_logout(request)
    return redirect("/login/?saiu=1")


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
def pagina_dns(request):
    return render(request, "painel/dns.html", {"pagina": "dns"})


@exige()
def pagina_dhcp(request):
    return render(request, "painel/dhcp.html", {"pagina": "dhcp"})


@exige()
def pagina_fluxos(request):
    return render(request, "painel/fluxos.html", {"pagina": "fluxos"})


@exige()
def pagina_vdi(request):
    return render(request, "painel/vdi.html", {"pagina": "vdi"})


@exige()
def pagina_logs(request):
    return render(request, "painel/logs.html", {"pagina": "logs", "fontes": logs.fontes()})


@exige(papeis=("administrador", "operador"))
def pagina_auditoria(request):
    escopo = "global" if papel(request.user) == "administrador" else "proprias"
    return render(request, "painel/auditoria.html", {"pagina": "auditoria", "escopo": escopo})


@exige(papeis=("administrador",))
def pagina_usuarios(request):
    return render(request, "painel/usuarios.html", {"pagina": "usuarios"})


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


# --- Ciclo de vida e configurações de serviços (via agente local + executor) -------------
@exige(papeis=("administrador", "operador"))
@require_POST
def api_servico_acao(request, servico):
    dados = _ler_payload(request)
    acao = (dados.get("acao") or "").strip().lower()
    confirmado = dados.get("confirmado")
    if confirmado not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a operação antes de executar."},
            status=400,
        )
    if servico not in agente.SERVICOS_CICLO:
        return JsonResponse({"erro": "servico_invalido", "mensagem": "Serviço não permitido."}, status=400)
    if acao not in agente.ACOES_CICLO:
        return JsonResponse(
            {"erro": "acao_invalida", "mensagem": "Ação inválida. Use iniciar, parar ou reiniciar."}, status=400
        )
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico=servico,
            acao=acao,
            parametros={"servico": servico, "acao": acao},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige()
@require_GET
def api_servico_config_ler(request, servico):
    try:
        return JsonResponse(agente.ler_config(servico))
    except ErroConsole as e:
        return _erro(e)


@exige(papeis=("administrador",))
@require_POST
def api_servico_config_aplicar(request, servico):
    dados = _ler_payload(request)
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a alteração de configuração."},
            status=400,
        )
    if servico not in agente.CONFIGS_PERMITIDAS:
        return JsonResponse(
            {"erro": "servico_invalido", "mensagem": "Serviço de configuração não suportado."}, status=400
        )
    meta = agente.CONFIGS_PERMITIDAS[servico]
    try:
        valor = int(dados.get("valor"))
    except (TypeError, ValueError):
        return JsonResponse({"erro": "valor_invalido", "mensagem": "Informe um número inteiro válido."}, status=400)
    if not (meta["min"] <= valor <= meta["max"]):
        return JsonResponse(
            {"erro": "fora_da_faixa", "mensagem": f"Valor fora da faixa permitida ({meta['min']} a {meta['max']})."},
            status=400,
        )
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="config",
            acao="aplicar",
            parametros={"servico": servico, "parametro": meta["parametro"], "valor": valor},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige(papeis=("administrador",))
@require_POST
def api_servico_config_restaurar(request, servico):
    dados = _ler_payload(request)
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a restauração do backup."},
            status=400,
        )
    if servico not in agente.CONFIGS_PERMITIDAS:
        return JsonResponse(
            {"erro": "servico_invalido", "mensagem": "Serviço de configuração não suportado."}, status=400
        )
    backup = (dados.get("backup") or "").strip()
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        return JsonResponse({"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}, status=400)
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="config",
            acao="restaurar",
            parametros={"servico": servico, "backup": backup},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige()
@require_GET
def api_email_fila(request):
    try:
        return JsonResponse(agente.fila_postfix())
    except ErroConsole as e:
        return _erro(e)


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
        auditoria.registrar_auditoria(
            request=request,
            recurso="ftp",
            acao="upload",
            resultado="falha",
            detalhes={"arquivo": arq.name[:80], "erro": e.codigo},
        )
        return _erro(e)
    auditoria.registrar_auditoria(
        request=request,
        recurso="ftp",
        acao="upload",
        resultado="sucesso",
        detalhes={"arquivo": nome, "tamanho": arq.size, "integro": integ["integro"]},
    )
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
        auditoria.registrar_auditoria(
            request=request,
            recurso="email",
            acao="listar",
            resultado="negado",
            detalhes={"conta": conta[:40]},
        )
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
        auditoria.registrar_auditoria(
            request=request,
            recurso="email",
            acao="ler",
            resultado="negado",
            detalhes={"conta": conta[:40]},
        )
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
        auditoria.registrar_auditoria(
            request=request,
            recurso="email",
            acao="enviar",
            resultado="negado",
            detalhes={"conta": conta[:40]},
        )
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
        auditoria.registrar_auditoria(
            request=request,
            recurso="email",
            acao="enviar",
            resultado="falha",
            detalhes={"conta": conta[:40], "para": (p.get("para") or "")[:120], "erro": e.codigo},
        )
        return _erro(e)
    auditoria.registrar_auditoria(
        request=request,
        recurso="email",
        acao="enviar",
        resultado="sucesso" if r["copia"]["ok"] else "falha_copia",
        detalhes={
            "conta": conta[:40],
            "para": (p.get("para") or "")[:120],
            "assunto": (p.get("assunto") or "")[:120],
            "copia_ok": r["copia"]["ok"],
        },
    )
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
        auditoria.registrar_auditoria(
            request=request,
            recurso="ssh.hostname",
            acao="alterar",
            resultado="falha",
            detalhes={"erro": e.codigo},
        )
        return _erro(e)
    auditoria.registrar_auditoria(
        request=request,
        recurso="ssh.hostname",
        acao="alterar",
        resultado="sucesso",
        detalhes={"anterior": anterior, "atual": atual},
    )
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
        auditoria.registrar_auditoria(
            request=request,
            recurso="ssh.hostname",
            acao="restaurar",
            resultado="falha",
            detalhes={"erro": e.codigo},
        )
        return _erro(e)
    auditoria.registrar_auditoria(
        request=request,
        recurso="ssh.hostname",
        acao="restaurar",
        resultado="sucesso",
        detalhes={"anterior": pendente.alterado_para, "atual": atual},
    )
    return JsonResponse(
        {"anterior": pendente.alterado_para, "atual": atual, "arquivo": arquivo, "confirmado": True}
    )


# --- DNS interno (BIND 9 via agente + executor) ------------------------------------------
@exige()
@require_GET
def api_dns_zonas(request):
    try:
        return JsonResponse(agente.dns_zonas())
    except ErroConsole as e:
        return _erro(e)


@exige(papeis=("administrador",))
@require_POST
def api_dns_adicionar(request):
    dados = _ler_payload(request)
    zona = (dados.get("zona") or "").strip().lower()
    nome = (dados.get("nome") or "").strip()
    tipo = (dados.get("tipo") or "").strip().upper()
    valor = (dados.get("valor") or "").strip()
    prioridade = dados.get("prioridade")

    if zona not in ("direta", "reversa"):
        return JsonResponse({"erro": "zona_invalida", "mensagem": "Zona inválida. Use direta ou reversa."}, status=400)
    if not nome or not tipo or not valor:
        return JsonResponse(
            {"erro": "campos_obrigatorios", "mensagem": "Preencha nome, tipo e valor do registro."}, status=400
        )
    params = {"zona": zona, "nome": nome, "tipo": tipo, "valor": valor}
    if prioridade not in (None, ""):
        params["prioridade"] = prioridade
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="dns",
            acao="adicionar_registro",
            parametros=params,
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige(papeis=("administrador",))
@require_POST
def api_dns_remover(request):
    dados = _ler_payload(request)
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a remoção do registro DNS."},
            status=400,
        )
    zona = (dados.get("zona") or "").strip().lower()
    nome = (dados.get("nome") or "").strip()
    tipo = (dados.get("tipo") or "").strip().upper()
    valor = (dados.get("valor") or "").strip()
    if zona not in ("direta", "reversa") or not nome or not tipo or not valor:
        return JsonResponse({"erro": "campos_obrigatorios", "mensagem": "Dados do registro incompletos."}, status=400)
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="dns",
            acao="remover_registro",
            parametros={"zona": zona, "nome": nome, "tipo": tipo, "valor": valor},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige(papeis=("administrador",))
@require_POST
def api_dns_restaurar(request):
    dados = _ler_payload(request)
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a restauração da zona DNS."},
            status=400,
        )
    zona = (dados.get("zona") or "").strip().lower()
    backup = (dados.get("backup") or "").strip()
    if zona not in ("direta", "reversa"):
        return JsonResponse({"erro": "zona_invalida", "mensagem": "Zona inválida."}, status=400)
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        return JsonResponse({"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}, status=400)
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="dns",
            acao="restaurar_zona",
            parametros={"zona": zona, "backup": backup},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


# --- DHCPv4 (Kea via agente + executor) --------------------------------------------------
@exige()
@require_GET
def api_dhcp_estado(request):
    try:
        return JsonResponse(agente.dhcp_estado())
    except ErroConsole as e:
        return _erro(e)


@exige(papeis=("administrador",))
@require_POST
def api_dhcp_adicionar_reserva(request):
    dados = _ler_payload(request)
    hw_address = (dados.get("hw_address") or "").strip().lower().replace("-", ":")
    ip_address = (dados.get("ip_address") or "").strip()
    hostname = (dados.get("hostname") or "").strip().lower()
    if not hw_address or not ip_address:
        return JsonResponse(
            {"erro": "campos_obrigatorios", "mensagem": "Informe o endereço MAC e o IP da reserva."}, status=400
        )
    params = {"hw_address": hw_address, "ip_address": ip_address}
    if hostname:
        params["hostname"] = hostname
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="dhcp",
            acao="adicionar_reserva",
            parametros=params,
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige(papeis=("administrador",))
@require_POST
def api_dhcp_remover_reserva(request):
    dados = _ler_payload(request)
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a remoção da reserva DHCP."},
            status=400,
        )
    hw_address = (dados.get("hw_address") or "").strip().lower().replace("-", ":")
    ip_address = (dados.get("ip_address") or "").strip()
    if not hw_address and not ip_address:
        return JsonResponse(
            {"erro": "identificador_ausente", "mensagem": "Informe o MAC ou IP da reserva."}, status=400
        )
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="dhcp",
            acao="remover_reserva",
            parametros={"hw_address": hw_address, "ip_address": ip_address},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige(papeis=("administrador",))
@require_POST
def api_dhcp_restaurar(request):
    dados = _ler_payload(request)
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a restauração do DHCP."},
            status=400,
        )
    backup = (dados.get("backup") or "").strip()
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        return JsonResponse({"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}, status=400)
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="dhcp",
            acao="restaurar",
            parametros={"backup": backup},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


# --- NetFlow / Fluxos de rede (Opção 25 via agente + executor) ---------------------------
@exige()
@require_GET
def api_netflow_resumo(request):
    try:
        return JsonResponse(agente.netflow_resumo(request.GET.get("limite", 50)))
    except ErroConsole as e:
        return _erro(e)


@exige(papeis=("administrador",))
@require_POST
def api_netflow_config_aplicar(request):
    dados = _ler_payload(request)
    try:
        versao = int(dados.get("versao"))
        maxlife = int(dados.get("maxlife"))
        limiar_mb = int(dados.get("limiar_mb"))
    except (TypeError, ValueError):
        return JsonResponse(
            {"erro": "parametro_invalido", "mensagem": "Versão, maxlife e limiar devem ser inteiros."},
            status=400,
        )
    if versao not in (5, 9):
        return JsonResponse({"erro": "versao_invalida", "mensagem": "Versão NetFlow permitida: 5 ou 9."}, status=400)
    if not (15 <= maxlife <= 600):
        return JsonResponse(
            {"erro": "maxlife_invalido", "mensagem": "maxlife deve estar entre 15 e 600 segundos."}, status=400
        )
    if not (1 <= limiar_mb <= 10000):
        return JsonResponse(
            {"erro": "limiar_invalido", "mensagem": "Limiar deve estar entre 1 e 10000 MB."}, status=400
        )
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="netflow",
            acao="aplicar_config",
            parametros={"versao": versao, "maxlife": maxlife, "limiar_mb": limiar_mb},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige(papeis=("administrador",))
@require_POST
def api_netflow_config_restaurar(request):
    dados = _ler_payload(request)
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a restauração do NetFlow."},
            status=400,
        )
    backup = (dados.get("backup") or "").strip()
    if not backup or "/" in backup or "\\" in backup or ".." in backup:
        return JsonResponse({"erro": "backup_invalido", "mensagem": "Nome de backup inválido."}, status=400)
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor=settings.SERVIDOR["nome"].lower(),
            servico="netflow",
            acao="restaurar_config",
            parametros={"backup": backup},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


# --- Laboratórios Virtuais / VDI (agente Windows via Host-Only + executor) ---------------
def _gerar_nome_vm(username, apelido=""):
    base = re.sub(r"[^a-z0-9-]+", "-", (apelido or username or "lab").lower()).strip("-")[:18]
    if not base:
        base = "lab"
    sufixo = uuid.uuid4().hex[:6]
    return f"VDI-LAB-{base}-{sufixo}"


@exige()
@require_GET
def api_vdi_estado(request):
    papel_atual = papel(request.user)
    eh_admin = papel_atual == "administrador"

    host_info = {"ok": False, "erro": ""}
    imagem_base_info = {}
    try:
        host_info = vdi.saude()
        vms_info = vdi.listar_vms()
        imagem_base_info = vms_info.get("imagem_base", {})
    except (ErroConsole, TimeoutError) as e:
        host_info = {"ok": False, "erro": getattr(e, "mensagem", str(e))}

    instancias_qs = InstanciaVDI.objects.all()
    ativas_global = instancias_qs.filter(estado__in=vdi.ESTADOS_ATIVOS_COTA).count()
    ram_alocada = (
        instancias_qs.filter(estado__in=vdi.ESTADOS_RAM_ALOCADA).aggregate(total=Sum("ram_mb"))["total"] or 0
    )
    minhas_ativas = instancias_qs.filter(
        Q(proprietario=request.user) | Q(proprietario_nome=request.user.username),
        estado__in=vdi.ESTADOS_ATIVOS_COTA,
    ).count()

    lista = []
    for inst in instancias_qs:
        eh_dono = inst.proprietario_id == request.user.id or inst.proprietario_nome == request.user.username
        pode_operar = eh_admin or (papel_atual == "operador" and eh_dono)
        lista.append(vdi.serializar_instancia(inst, pode_operar=pode_operar))

    return JsonResponse(
        {
            "host": host_info,
            "imagem_base": imagem_base_info,
            "catalogo": {
                "imagens": list(settings.VDI_IMAGENS),
                "perfis": [
                    {"chave": k, **v} for k, v in settings.VDI_PERFIS.items()
                ],
            },
            "capacidade": {
                "instancias_ativas": ativas_global,
                "max_instancias": settings.VDI_MAX_INSTANCIAS,
                "ram_alocada_mb": ram_alocada,
                "max_ram_mb": settings.VDI_MAX_RAM_TOTAL_MB,
                "cota_usuario": settings.VDI_COTA_USUARIO,
                "minhas_instancias": minhas_ativas,
            },
            "instancias": lista,
        }
    )


@exige(papeis=("administrador", "operador"))
@require_POST
def api_vdi_criar(request):
    dados = _ler_payload(request)
    imagem = (dados.get("imagem_base") or (settings.VDI_IMAGENS[0] if settings.VDI_IMAGENS else "")).strip()
    perfil_chave = (dados.get("perfil") or "").strip().lower()
    apelido = (dados.get("apelido") or "").strip().lower()
    chave_idem = (dados.get("chave_idempotencia") or "").strip()[:120]

    if imagem not in settings.VDI_IMAGENS:
        return JsonResponse({"erro": "imagem_invalida", "mensagem": "Imagem base não autorizada no catálogo."}, status=400)
    if perfil_chave not in settings.VDI_PERFIS:
        return JsonResponse({"erro": "perfil_invalido", "mensagem": "Perfil de hardware inválido."}, status=400)

    perfil_cfg = settings.VDI_PERFIS[perfil_chave]
    cpus = perfil_cfg["cpus"]
    ram_mb = perfil_cfg["ram_mb"]

    with transaction.atomic():
        if chave_idem:
            existente = (
                InstanciaVDI.objects.filter(chave_idempotencia=chave_idem)
                .exclude(estado="falha")
                .first()
            )
            if existente is not None:
                return JsonResponse(
                    {"instancia": vdi.serializar_instancia(existente, pode_operar=True), "duplicada": True},
                    status=200,
                )

        minhas = InstanciaVDI.objects.filter(
            Q(proprietario=request.user) | Q(proprietario_nome=request.user.username),
            estado__in=vdi.ESTADOS_ATIVOS_COTA,
        ).count()
        if minhas >= settings.VDI_COTA_USUARIO:
            auditoria.registrar_auditoria(
                request=request,
                recurso="vdi",
                acao="criar",
                resultado="recusado_cota",
                detalhes={"minhas": minhas, "cota": settings.VDI_COTA_USUARIO},
            )
            return JsonResponse(
                {
                    "erro": "cota_excedida",
                    "mensagem": f"Cota por usuário atingida ({minhas}/{settings.VDI_COTA_USUARIO} instâncias).",
                },
                status=409,
            )

        ativas_global = InstanciaVDI.objects.filter(estado__in=vdi.ESTADOS_ATIVOS_COTA).count()
        if ativas_global >= settings.VDI_MAX_INSTANCIAS:
            return JsonResponse(
                {
                    "erro": "limite_instancias",
                    "mensagem": f"Limite global de instâncias atingido ({ativas_global}/{settings.VDI_MAX_INSTANCIAS}).",
                },
                status=409,
            )

        ram_alocada = (
            InstanciaVDI.objects.filter(estado__in=vdi.ESTADOS_RAM_ALOCADA).aggregate(total=Sum("ram_mb"))[
                "total"
            ]
            or 0
        )
        if ram_alocada + ram_mb > settings.VDI_MAX_RAM_TOTAL_MB:
            return JsonResponse(
                {
                    "erro": "capacidade_ram",
                    "mensagem": (
                        f"Capacidade de RAM insuficiente ({ram_alocada + ram_mb} MB excede o teto de "
                        f"{settings.VDI_MAX_RAM_TOTAL_MB} MB)."
                    ),
                },
                status=409,
            )

        nome_vm = _gerar_nome_vm(request.user.username, apelido)
        inst = InstanciaVDI.objects.create(
            nome_vm=nome_vm,
            proprietario=request.user,
            proprietario_nome=request.user.username,
            imagem_base=imagem,
            perfil_nome=perfil_chave,
            cpus=cpus,
            ram_mb=ram_mb,
            estado="solicitada",
            chave_idempotencia=chave_idem,
        )

    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor="host-windows",
            servico="vdi",
            acao="criar",
            parametros={
                "instancia_id": str(inst.id),
                "nome_vm": inst.nome_vm,
                "imagem_base": imagem,
                "perfil": perfil_chave,
                "cpus": cpus,
                "ram_mb": ram_mb,
            },
            chave_idempotencia=chave_idem,
        )
    except ErroConsole as e:
        inst.delete()
        return _erro(e)

    return JsonResponse(
        {
            "tarefa": executor.serializar_tarefa(tarefa),
            "instancia": vdi.serializar_instancia(inst, pode_operar=True),
        },
        status=202,
    )


@exige(papeis=("administrador", "operador"))
@require_POST
def api_vdi_acao(request, inst_id):
    dados = _ler_payload(request)
    acao = (dados.get("acao") or "").strip().lower()
    if acao not in ("iniciar", "desligar", "excluir"):
        return JsonResponse(
            {"erro": "acao_invalida", "mensagem": "Ação inválida. Use iniciar, desligar ou excluir."},
            status=400,
        )
    if dados.get("confirmado") not in (True, "true", "1", "sim"):
        return JsonResponse(
            {"erro": "confirmacao_obrigatoria", "mensagem": "Confirme explicitamente a ação na instância VDI."},
            status=400,
        )

    inst = InstanciaVDI.objects.filter(id=inst_id).first()
    if inst is None:
        return JsonResponse({"erro": "nao_encontrada", "mensagem": "Instância VDI não encontrada."}, status=404)

    if papel(request.user) != "administrador":
        if inst.proprietario_id != request.user.id and inst.proprietario_nome != request.user.username:
            auditoria.registrar_auditoria(
                request=request,
                recurso="vdi",
                acao=acao,
                resultado="negado",
                correlacao=str(inst.id),
                detalhes={"nome_vm": inst.nome_vm, "proprietario": inst.proprietario_nome},
            )
            return _negar()

    forcar = dados.get("forcar") in (True, "true", "1", "sim")
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor="host-windows",
            servico="vdi",
            acao=acao,
            parametros={"instancia_id": str(inst.id), "nome_vm": inst.nome_vm, "forcar": forcar},
            chave_idempotencia=(dados.get("chave_idempotencia") or ""),
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


@exige(papeis=("administrador",))
@require_POST
def api_vdi_reconciliar(request):
    try:
        tarefa = executor.enfileirar_tarefa(
            request=request,
            servidor="host-windows",
            servico="vdi",
            acao="reconciliar",
            parametros={},
        )
    except ErroConsole as e:
        return _erro(e)
    return JsonResponse({"tarefa": executor.serializar_tarefa(tarefa)}, status=202)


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


# --- Auditoria persistente (somente leitura) ---------------------------------------------
@exige(papeis=("administrador", "operador"))
@require_GET
def api_auditoria_listar(request):
    eh_admin = papel(request.user) == "administrador"
    if eh_admin:
        qs = RegistroAuditoria.objects.all()
        escopo = "global"
    else:
        qs = RegistroAuditoria.objects.filter(
            Q(usuario=request.user) | Q(usuario_nome=request.user.username)
        )
        escopo = "proprias"

    if eh_admin:
        f_usuario = (request.GET.get("usuario") or "").strip()
        if f_usuario:
            qs = qs.filter(usuario_nome__icontains=f_usuario)

    f_recurso = (request.GET.get("recurso") or "").strip()
    if f_recurso:
        qs = qs.filter(recurso__icontains=f_recurso)

    f_acao = (request.GET.get("acao") or "").strip()
    if f_acao:
        qs = qs.filter(acao__icontains=f_acao)

    f_resultado = (request.GET.get("resultado") or "").strip()
    if f_resultado:
        qs = qs.filter(resultado__iexact=f_resultado)

    f_busca = (request.GET.get("busca") or "").strip()
    if f_busca:
        qs = qs.filter(
            Q(usuario_nome__icontains=f_busca)
            | Q(recurso__icontains=f_busca)
            | Q(acao__icontains=f_busca)
            | Q(correlacao__icontains=f_busca)
            | Q(ip_origem__icontains=f_busca)
        )

    try:
        pagina = max(1, int(request.GET.get("pagina", 1)))
    except (TypeError, ValueError):
        pagina = 1
    try:
        por_pagina = max(1, min(int(request.GET.get("por_pagina", 25)), 100))
    except (TypeError, ValueError):
        por_pagina = 25

    total = qs.count()
    total_paginas = max(1, math.ceil(total / por_pagina))
    if pagina > total_paginas:
        pagina = total_paginas
    inicio = (pagina - 1) * por_pagina
    registros = qs[inicio : inicio + por_pagina]

    itens = [
        {
            "id": r.id,
            "criado_em": r.criado_em.isoformat() if r.criado_em else None,
            "usuario": r.usuario_nome,
            "perfil": r.perfil,
            "recurso": r.recurso,
            "acao": r.acao,
            "resultado": r.resultado,
            "correlacao": r.correlacao,
            "ip_origem": r.ip_origem,
            "detalhes": r.detalhes,
        }
        for r in registros
    ]
    return JsonResponse(
        {
            "itens": itens,
            "pagina": pagina,
            "total_paginas": total_paginas,
            "total": total,
            "escopo": escopo,
        }
    )


# --- Tarefas operacionais persistentes ---------------------------------------------------
@exige(papeis=("administrador", "operador"))
@require_GET
def api_tarefas_listar(request):
    eh_admin = papel(request.user) == "administrador"
    if eh_admin:
        qs = TarefaOperacional.objects.all()
        escopo = "global"
    else:
        qs = TarefaOperacional.objects.filter(
            Q(usuario=request.user) | Q(usuario_nome=request.user.username)
        )
        escopo = "proprias"
    return JsonResponse(
        {
            "tarefas": [executor.serializar_tarefa(t) for t in qs[:50]],
            "escopo": escopo,
        }
    )


@exige(papeis=("administrador", "operador"))
@require_GET
def api_tarefa_detalhe(request, tarefa_id):
    tarefa = TarefaOperacional.objects.filter(id=tarefa_id).first()
    if tarefa is None:
        return JsonResponse({"erro": "nao_encontrada", "mensagem": "Tarefa não encontrada."}, status=404)
    if papel(request.user) != "administrador":
        if tarefa.usuario_id != request.user.id and tarefa.usuario_nome != request.user.username:
            auditoria.registrar_auditoria(
                request=request,
                recurso="tarefas",
                acao="consultar",
                resultado="negado",
                correlacao=str(tarefa.id),
            )
            return _negar()
    return JsonResponse(executor.serializar_tarefa(tarefa))


# --- Gestão de usuários (exclusivo administrador) ----------------------------------------
PERMISSOES_PERFIS = {
    "administrador": ["enviar_arquivo", "enviar_email", "alterar_hostname"],
    "operador": ["enviar_arquivo", "enviar_email"],
    "leitor": [],
}
USERNAME_VALIDO = re.compile(r"^[A-Za-z0-9._-]{3,40}$")


def _garantir_grupos():
    grupos = {}
    for nome, codigos in PERMISSOES_PERFIS.items():
        grupo, _ = Group.objects.get_or_create(name=nome)
        perms = Permission.objects.filter(content_type__app_label="painel", codename__in=codigos)
        grupo.permissions.set(perms)
        grupos[nome] = grupo
    return grupos


def _ler_payload(request):
    if (request.content_type or "").startswith("application/json"):
        try:
            dados = json.loads(request.body.decode("utf-8") or "{}")
            return dados if isinstance(dados, dict) else {}
        except (ValueError, UnicodeDecodeError):
            return {}
    dados = request.POST.dict()
    if "contas_email" in request.POST:
        dados["contas_email"] = request.POST.getlist("contas_email")
    return dados


def _normalizar_contas(bruto):
    if bruto is None:
        return []
    if isinstance(bruto, str):
        lista = [x.strip() for x in bruto.split(",") if x.strip()]
    elif isinstance(bruto, list):
        lista = [str(x).strip() for x in bruto if str(x).strip()]
    else:
        raise ErroConsole("Lista de contas de e-mail inválida.", "contas_invalidas")
    invalidas = [c for c in lista if c not in settings.CONTAS_EMAIL]
    if invalidas:
        raise ErroConsole(f"Conta de e-mail desconhecida: {', '.join(invalidas[:5])}.", "contas_invalidas")
    return list(dict.fromkeys(lista))


def _serializar_usuario(u):
    return {
        "id": u.id,
        "username": u.username,
        "is_active": u.is_active,
        "papel": papel(u) or "",
        "contas_email": sorted(u.contas_email.values_list("conta", flat=True)),
        "last_login": u.last_login.isoformat() if u.last_login else None,
        "eh_proprio": False,
    }


@exige(papeis=("administrador",))
@require_GET
def api_usuarios_listar(request):
    User = get_user_model()
    usuarios = []
    for u in User.objects.prefetch_related("groups", "contas_email").order_by("username"):
        item = _serializar_usuario(u)
        item["eh_proprio"] = u.id == request.user.id
        usuarios.append(item)
    return JsonResponse(
        {
            "usuarios": usuarios,
            "papeis": list(PAPEIS),
            "contas_disponiveis": correio.contas_publicas(list(settings.CONTAS_EMAIL)),
        }
    )


@exige(papeis=("administrador",))
@require_POST
def api_usuarios_criar(request):
    User = get_user_model()
    dados = _ler_payload(request)
    username = (dados.get("username") or "").strip()
    senha = dados.get("senha") or ""
    perfil_alvo = (dados.get("papel") or "").strip()

    if not USERNAME_VALIDO.match(username):
        return JsonResponse(
            {
                "erro": "username",
                "mensagem": "Usuário inválido: use de 3 a 40 caracteres (letras, números, ponto, hífen ou sublinhado).",
            },
            status=400,
        )
    if User.objects.filter(username=username).exists():
        return JsonResponse({"erro": "duplicado", "mensagem": "Este nome de usuário já existe."}, status=400)
    if perfil_alvo not in PAPEIS:
        return JsonResponse({"erro": "papel", "mensagem": "Perfil inválido."}, status=400)
    try:
        validate_password(senha)
        contas = _normalizar_contas(dados.get("contas_email"))
    except ValidationError as e:
        return JsonResponse({"erro": "senha", "mensagem": "; ".join(e.messages)}, status=400)
    except ErroConsole as e:
        return _erro(e)

    grupos = _garantir_grupos()
    novo = User.objects.create_user(username=username, password=senha)
    novo.groups.set([grupos[perfil_alvo]])
    for c in contas:
        ContaAutorizada.objects.get_or_create(usuario=novo, conta=c)

    auditoria.registrar_auditoria(
        request=request,
        recurso="usuarios",
        acao="criar",
        resultado="sucesso",
        detalhes={"usuario_alvo": novo.username, "papel": perfil_alvo, "contas_email": contas},
    )
    return JsonResponse({"usuario": _serializar_usuario(novo)}, status=201)


@exige(papeis=("administrador",))
@require_POST
def api_usuarios_atualizar(request, uid):
    User = get_user_model()
    alvo = User.objects.filter(id=uid).first()
    if alvo is None:
        return JsonResponse({"erro": "nao_encontrado", "mensagem": "Usuário não encontrado."}, status=404)

    dados = _ler_payload(request)
    papel_anterior = papel(alvo) or ""
    ativo_anterior = alvo.is_active
    contas_anteriores = sorted(alvo.contas_email.values_list("conta", flat=True))

    perfil_novo = (dados.get("papel") or papel_anterior).strip()
    if perfil_novo not in PAPEIS:
        return JsonResponse({"erro": "papel", "mensagem": "Perfil inválido."}, status=400)

    ativo_raw = dados.get("is_active", alvo.is_active)
    if isinstance(ativo_raw, str):
        ativo_novo = ativo_raw.strip().lower() in ("1", "true", "sim", "yes", "on")
    else:
        ativo_novo = bool(ativo_raw)

    if alvo.id == request.user.id:
        if not ativo_novo:
            return JsonResponse(
                {"erro": "auto_desativacao", "mensagem": "Não é permitido desativar o próprio usuário."},
                status=400,
            )
        if perfil_novo != "administrador":
            return JsonResponse(
                {
                    "erro": "auto_rebaixamento",
                    "mensagem": "Não é permitido remover o perfil administrador do próprio usuário.",
                },
                status=400,
            )

    senha_nova = dados.get("senha") or ""
    try:
        if senha_nova:
            validate_password(senha_nova, user=alvo)
        contas_novas = (
            _normalizar_contas(dados.get("contas_email"))
            if "contas_email" in dados
            else contas_anteriores
        )
    except ValidationError as e:
        return JsonResponse({"erro": "senha", "mensagem": "; ".join(e.messages)}, status=400)
    except ErroConsole as e:
        return _erro(e)

    grupos = _garantir_grupos()
    alvo.is_active = ativo_novo
    if alvo.is_superuser and perfil_novo != "administrador":
        alvo.is_superuser = False
    if senha_nova:
        alvo.set_password(senha_nova)
    alvo.save()

    outros_grupos = list(alvo.groups.exclude(name__in=PAPEIS))
    alvo.groups.set(outros_grupos + [grupos[perfil_novo]])

    ContaAutorizada.objects.filter(usuario=alvo).exclude(conta__in=contas_novas).delete()
    for c in contas_novas:
        ContaAutorizada.objects.get_or_create(usuario=alvo, conta=c)

    auditoria.registrar_auditoria(
        request=request,
        recurso="usuarios",
        acao="atualizar",
        resultado="sucesso",
        detalhes={
            "usuario_alvo": alvo.username,
            "antes": {"papel": papel_anterior, "is_active": ativo_anterior, "contas_email": contas_anteriores},
            "depois": {"papel": perfil_novo, "is_active": ativo_novo, "contas_email": sorted(contas_novas)},
            "senha_redefinida": bool(senha_nova),
        },
    )
    item = _serializar_usuario(alvo)
    item["eh_proprio"] = alvo.id == request.user.id
    return JsonResponse({"usuario": item})
