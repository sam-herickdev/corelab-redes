"""Executor de tarefas operacionais persistente no banco com fila e reconciliação."""

import logging
import queue
import threading

from django.db import close_old_connections, transaction
from django.db.utils import OperationalError, ProgrammingError
from django.utils import timezone

from .auditoria import registrar_auditoria, sanitizar_dados
from .integracao.erros import ErroConsole
from .models import TarefaOperacional

log = logging.getLogger("painel.executor")

_handlers = {}
_fila = queue.Queue()
_trava = threading.Lock()
_iniciado = False


class ErroConflitoTarefa(ErroConsole):
    """Indica operação concorrente incompatível no mesmo servidor/serviço (HTTP 409)."""

    def __init__(self, mensagem):
        super().__init__(mensagem, "conflito")


def registrar_handler(servico, acao, fn):
    """Registra função executada pelo worker para o par (servico, acao)."""
    _handlers[(servico, acao)] = fn


def serializar_tarefa(t):
    return {
        "id": str(t.id),
        "criado_em": t.criado_em.isoformat() if t.criado_em else None,
        "iniciado_em": t.iniciado_em.isoformat() if t.iniciado_em else None,
        "finalizado_em": t.finalizado_em.isoformat() if t.finalizado_em else None,
        "usuario": t.usuario_nome,
        "perfil": t.perfil,
        "servidor": t.servidor,
        "servico": t.servico,
        "acao": t.acao,
        "parametros": t.parametros,
        "estado": t.estado,
        "mensagem": t.mensagem,
        "resultado": t.resultado,
    }


def reconciliar_tarefas_pendentes():
    """Marca tarefas presas em execução como desconhecidas e re-enfileira solicitadas."""
    try:
        agora = timezone.now()
        presas = list(TarefaOperacional.objects.filter(estado="em_execucao"))
        for tarefa in presas:
            tarefa.estado = "resultado_desconhecido"
            tarefa.mensagem = (
                "Execução interrompida antes da confirmação; reconcilie o estado do serviço."
            )
            tarefa.finalizado_em = agora
            tarefa.save(update_fields=["estado", "mensagem", "finalizado_em"])
            registrar_auditoria(
                usuario=tarefa.usuario,
                usuario_nome=tarefa.usuario_nome,
                perfil=tarefa.perfil,
                recurso=f"tarefa.{tarefa.servico}",
                acao=tarefa.acao,
                resultado="resultado_desconhecido",
                correlacao=str(tarefa.id),
                detalhes={"servidor": tarefa.servidor, "motivo": "reconciliacao_inicializacao"},
            )

        pendentes = TarefaOperacional.objects.filter(estado="solicitada").order_by("criado_em")
        for tarefa in pendentes:
            _fila.put(str(tarefa.id))
    except (OperationalError, ProgrammingError):
        log.warning("tabelas ainda não migradas; reconciliação de tarefas adiada")
    except Exception:
        log.exception("erro ao reconciliar tarefas pendentes")


def _executar_tarefa(tarefa_id):
    try:
        tarefa = TarefaOperacional.objects.filter(id=tarefa_id).first()
        if tarefa is None or tarefa.estado != "solicitada":
            return

        tarefa.estado = "em_execucao"
        tarefa.iniciado_em = timezone.now()
        tarefa.save(update_fields=["estado", "iniciado_em"])

        handler = _handlers.get((tarefa.servico, tarefa.acao))
        if handler is None:
            tarefa.estado = "falha"
            tarefa.mensagem = f"Operação não suportada pelo executor: {tarefa.servico}.{tarefa.acao}."
            tarefa.finalizado_em = timezone.now()
            tarefa.save(update_fields=["estado", "mensagem", "finalizado_em"])
        else:
            try:
                saida = handler(tarefa)
                tarefa.estado = "concluida"
                if isinstance(saida, dict):
                    tarefa.resultado = sanitizar_dados(saida)
                    tarefa.mensagem = str(saida.get("mensagem", "Operação concluída com sucesso."))[:500]
                else:
                    tarefa.resultado = {"saida": sanitizar_dados(saida)} if saida is not None else {}
                    tarefa.mensagem = "Operação concluída com sucesso."
            except TimeoutError:
                tarefa.estado = "resultado_desconhecido"
                tarefa.mensagem = (
                    "Tempo esgotado aguardando confirmação remota; reconcilie o estado antes de tentar novamente."
                )
            except ErroConsole as e:
                tarefa.estado = "falha"
                tarefa.mensagem = e.mensagem
            except Exception:
                log.exception("erro inesperado executando tarefa %s (%s.%s)", tarefa.id, tarefa.servico, tarefa.acao)
                tarefa.estado = "falha"
                tarefa.mensagem = "Erro interno ao executar a tarefa (consulte os logs do serviço)."
            finally:
                tarefa.finalizado_em = timezone.now()
                tarefa.save(update_fields=["estado", "mensagem", "resultado", "finalizado_em"])

        registrar_auditoria(
            usuario=tarefa.usuario,
            usuario_nome=tarefa.usuario_nome,
            perfil=tarefa.perfil,
            recurso=f"tarefa.{tarefa.servico}",
            acao=tarefa.acao,
            resultado=tarefa.estado,
            correlacao=str(tarefa.id),
            detalhes={"servidor": tarefa.servidor, "mensagem": tarefa.mensagem[:250]},
        )
    finally:
        close_old_connections()


def _loop_worker():
    while True:
        tarefa_id = _fila.get()
        try:
            _executar_tarefa(tarefa_id)
        except Exception:
            log.exception("falha no worker do executor ao processar tarefa %s", tarefa_id)
        finally:
            _fila.task_done()


def _registrar_handlers_padrao():
    from .integracao import agente, metricas, ssh, vdi
    from .models import InstanciaVDI

    def _criar_handler_servico(srv, acao_nome):
        def _exec(tarefa):
            res = agente.executar_acao_servico(srv, acao_nome)
            metricas.atualizar_servicos_agora()
            est = res.get("estado", {})
            return {
                "servico": srv,
                "acao": acao_nome,
                "estado": est,
                "mensagem": f"{srv}: {acao_nome} concluído ({est.get('active_state', '?')} / {est.get('sub_state', '?')}).",
            }

        return _exec

    for srv in agente.SERVICOS_CICLO:
        for acao_nome in agente.ACOES_CICLO:
            if (srv, acao_nome) not in _handlers:
                registrar_handler(srv, acao_nome, _criar_handler_servico(srv, acao_nome))

    def _handler_config_aplicar(tarefa):
        srv = tarefa.parametros.get("servico", "")
        valor = tarefa.parametros.get("valor")
        res = agente.aplicar_config(srv, valor)
        if srv == "ssh":
            try:
                ssh.executar("identificar")
            except ErroConsole as e:
                if res.get("backup"):
                    agente.restaurar_config("ssh", res["backup"])
                raise ErroConsole(
                    "Nova conexão SSH não confirmada após aplicar MaxAuthTries; backup restaurado.",
                    "ssh_verificacao_falhou",
                ) from e
        metricas.atualizar_servicos_agora()
        return {
            **res,
            "mensagem": f"{srv}: {res.get('parametro')} alterado para {res.get('atual')} (backup {res.get('backup')}).",
        }

    def _handler_config_restaurar(tarefa):
        srv = tarefa.parametros.get("servico", "")
        backup = tarefa.parametros.get("backup", "")
        res = agente.restaurar_config(srv, backup)
        metricas.atualizar_servicos_agora()
        return {
            **res,
            "mensagem": f"{srv}: backup {backup} restaurado (valor atual: {res.get('valor_atual')}).",
        }

    def _handler_dns_adicionar(tarefa):
        p = tarefa.parametros
        res = agente.dns_adicionar_registro(
            p.get("zona", ""),
            p.get("nome", ""),
            p.get("tipo", ""),
            p.get("valor", ""),
            p.get("prioridade"),
        )
        metricas.atualizar_servicos_agora()
        reg = res.get("registro", {})
        return {
            **res,
            "mensagem": f"DNS ({res.get('zona')}): registro {reg.get('nome')} {reg.get('tipo')} {reg.get('valor')} adicionado (serial {res.get('serial')}).",
        }

    def _handler_dns_remover(tarefa):
        p = tarefa.parametros
        res = agente.dns_remover_registro(
            p.get("zona", ""), p.get("nome", ""), p.get("tipo", ""), p.get("valor", "")
        )
        metricas.atualizar_servicos_agora()
        rem = res.get("removido", {})
        return {
            **res,
            "mensagem": f"DNS ({res.get('zona')}): registro {rem.get('nome')} {rem.get('tipo')} removido (serial {res.get('serial')}).",
        }

    def _handler_dns_restaurar(tarefa):
        p = tarefa.parametros
        res = agente.dns_restaurar_zona(p.get("zona", ""), p.get("backup", ""))
        metricas.atualizar_servicos_agora()
        return {
            **res,
            "mensagem": f"DNS ({res.get('zona')}): backup {res.get('backup')} restaurado (serial {res.get('serial')}).",
        }

    if ("config", "aplicar") not in _handlers:
        registrar_handler("config", "aplicar", _handler_config_aplicar)
    if ("config", "restaurar") not in _handlers:
        registrar_handler("config", "restaurar", _handler_config_restaurar)
    if ("dns", "adicionar_registro") not in _handlers:
        registrar_handler("dns", "adicionar_registro", _handler_dns_adicionar)
    if ("dns", "remover_registro") not in _handlers:
        registrar_handler("dns", "remover_registro", _handler_dns_remover)
    def _handler_dhcp_adicionar(tarefa):
        p = tarefa.parametros
        res = agente.dhcp_adicionar_reserva(
            p.get("hw_address", ""), p.get("ip_address", ""), p.get("hostname", "")
        )
        metricas.atualizar_servicos_agora()
        r = res.get("reserva", {})
        return {
            **res,
            "mensagem": f"DHCP: reserva {r.get('hw_address')} → {r.get('ip_address')} adicionada (backup {res.get('backup')}).",
        }

    def _handler_dhcp_remover(tarefa):
        p = tarefa.parametros
        res = agente.dhcp_remover_reserva(p.get("hw_address", ""), p.get("ip_address", ""))
        metricas.atualizar_servicos_agora()
        rem = res.get("removida", {})
        return {
            **res,
            "mensagem": f"DHCP: reserva {rem.get('hw_address')} ({rem.get('ip_address')}) removida (backup {res.get('backup')}).",
        }

    def _handler_dhcp_restaurar(tarefa):
        p = tarefa.parametros
        res = agente.dhcp_restaurar(p.get("backup", ""))
        metricas.atualizar_servicos_agora()
        return {
            **res,
            "mensagem": f"DHCP: backup {res.get('backup')} restaurado com sucesso.",
        }

    if ("dns", "restaurar_zona") not in _handlers:
        registrar_handler("dns", "restaurar_zona", _handler_dns_restaurar)
    if ("dhcp", "adicionar_reserva") not in _handlers:
        registrar_handler("dhcp", "adicionar_reserva", _handler_dhcp_adicionar)
    if ("dhcp", "remover_reserva") not in _handlers:
        registrar_handler("dhcp", "remover_reserva", _handler_dhcp_remover)
    def _handler_netflow_aplicar(tarefa):
        p = tarefa.parametros
        res = agente.netflow_aplicar_config(
            p.get("versao"), p.get("maxlife"), p.get("limiar_mb")
        )
        metricas.atualizar_servicos_agora()
        cfg = res.get("config", {})
        return {
            **res,
            "mensagem": (
                f"NetFlow: v{cfg.get('versao')}, maxlife={cfg.get('maxlife')}s, "
                f"limiar={cfg.get('limiar_mb')} MB (backup {res.get('backup')})."
            ),
        }

    def _handler_netflow_restaurar(tarefa):
        p = tarefa.parametros
        res = agente.netflow_restaurar_config(p.get("backup", ""))
        metricas.atualizar_servicos_agora()
        return {
            **res,
            "mensagem": f"NetFlow: backup {res.get('backup')} restaurado com sucesso.",
        }

    if ("dhcp", "restaurar") not in _handlers:
        registrar_handler("dhcp", "restaurar", _handler_dhcp_restaurar)
    if ("netflow", "aplicar_config") not in _handlers:
        registrar_handler("netflow", "aplicar_config", _handler_netflow_aplicar)
    def _handler_vdi_criar(tarefa):
        inst_id = tarefa.parametros.get("instancia_id")
        inst = InstanciaVDI.objects.filter(id=inst_id).first()
        if inst is None:
            raise ErroConsole("Instância VDI não encontrada no banco.", "nao_encontrada")
        inst.estado = "em_criacao"
        inst.erro_ultimo = ""
        inst.save(update_fields=["estado", "erro_ultimo", "atualizado_em"])
        try:
            res = vdi.criar_instancia(
                inst.nome_vm, inst.imagem_base, inst.cpus, inst.ram_mb, inst.proprietario_nome
            )
            inst.estado = "iniciando"
            inst.ip_acesso = res.get("ip") or ""
            inst.save(update_fields=["estado", "ip_acesso", "atualizado_em"])
            inst.estado = "disponivel"
            inst.save(update_fields=["estado", "atualizado_em"])
        except Exception as e:
            inst.estado = "falha"
            inst.erro_ultimo = str(e)[:400]
            inst.save(update_fields=["estado", "erro_ultimo", "atualizado_em"])
            raise
        return {
            **res,
            "instancia_id": str(inst.id),
            "mensagem": f"Instância VDI {inst.nome_vm} criada e iniciada com sucesso.",
        }

    def _handler_vdi_iniciar(tarefa):
        inst = InstanciaVDI.objects.filter(id=tarefa.parametros.get("instancia_id")).first()
        if inst is None:
            raise ErroConsole("Instância VDI não encontrada.", "nao_encontrada")
        inst.estado = "iniciando"
        inst.erro_ultimo = ""
        inst.save(update_fields=["estado", "erro_ultimo", "atualizado_em"])
        try:
            res = vdi.iniciar_instancia(inst.nome_vm)
            inst.estado = "disponivel"
            if res.get("ip"):
                inst.ip_acesso = res["ip"]
            inst.save(update_fields=["estado", "ip_acesso", "atualizado_em"])
        except Exception as e:
            inst.estado = "falha"
            inst.erro_ultimo = str(e)[:400]
            inst.save(update_fields=["estado", "erro_ultimo", "atualizado_em"])
            raise
        return {**res, "mensagem": f"Instância VDI {inst.nome_vm} iniciada."}

    def _handler_vdi_desligar(tarefa):
        inst = InstanciaVDI.objects.filter(id=tarefa.parametros.get("instancia_id")).first()
        if inst is None:
            raise ErroConsole("Instância VDI não encontrada.", "nao_encontrada")
        forcar = bool(tarefa.parametros.get("forcar", False))
        res = vdi.desligar_instancia(inst.nome_vm, forcar=forcar)
        inst.estado = "desligada"
        inst.save(update_fields=["estado", "atualizado_em"])
        return {**res, "mensagem": f"Instância VDI {inst.nome_vm} desligada ({res.get('acao', 'acpi')})."}

    def _handler_vdi_excluir(tarefa):
        inst = InstanciaVDI.objects.filter(id=tarefa.parametros.get("instancia_id")).first()
        if inst is None:
            raise ErroConsole("Instância VDI não encontrada.", "nao_encontrada")
        nome_vm = inst.nome_vm
        inst.estado = "em_exclusao"
        inst.save(update_fields=["estado", "atualizado_em"])
        try:
            res = vdi.excluir_instancia(nome_vm)
            inst.delete()
        except Exception as e:
            inst.estado = "falha"
            inst.erro_ultimo = str(e)[:400]
            inst.save(update_fields=["estado", "erro_ultimo", "atualizado_em"])
            raise
        return {**res, "mensagem": f"Instância VDI {nome_vm} excluída com sucesso."}

    def _handler_vdi_reconciliar(tarefa):
        res = vdi.reconciliar_instancias()
        return {
            **res,
            "mensagem": (
                f"Reconciliação VDI concluída: {res['atualizadas']} atualizada(s), "
                f"{res['ausentes']} ausente(s), {res['total_host']} VM(s) no host."
            ),
        }

    if ("netflow", "restaurar_config") not in _handlers:
        registrar_handler("netflow", "restaurar_config", _handler_netflow_restaurar)
    if ("vdi", "criar") not in _handlers:
        registrar_handler("vdi", "criar", _handler_vdi_criar)
    if ("vdi", "iniciar") not in _handlers:
        registrar_handler("vdi", "iniciar", _handler_vdi_iniciar)
    if ("vdi", "desligar") not in _handlers:
        registrar_handler("vdi", "desligar", _handler_vdi_desligar)
    if ("vdi", "excluir") not in _handlers:
        registrar_handler("vdi", "excluir", _handler_vdi_excluir)
    if ("vdi", "reconciliar") not in _handlers:
        registrar_handler("vdi", "reconciliar", _handler_vdi_reconciliar)


def iniciar_executor():
    """Inicia a thread daemon do executor (idempotente)."""
    global _iniciado
    with _trava:
        if _iniciado:
            return
        _iniciado = True
    _registrar_handlers_padrao()
    reconciliar_tarefas_pendentes()
    threading.Thread(target=_loop_worker, name="executor-tarefas", daemon=True).start()
    log.info("executor de tarefas persistente iniciado")


def enfileirar_tarefa(
    *,
    request=None,
    usuario=None,
    servidor="debian",
    servico,
    acao,
    parametros=None,
    chave_idempotencia="",
):
    """Persiste a tarefa com verificação de idempotência/concorrência e coloca na fila."""
    from .permissoes import papel

    if usuario is None and request is not None:
        u = getattr(request, "user", None)
        if u is not None and u.is_authenticated:
            usuario = u

    usuario_nome = usuario.username if usuario is not None else "sistema"
    perfil_nome = (papel(usuario) if usuario is not None else "") or ""
    params_limpos = sanitizar_dados(parametros or {})
    if not isinstance(params_limpos, dict):
        params_limpos = {"valor": params_limpos}
    chave = (chave_idempotencia or "").strip()[:120]

    with _trava:
        with transaction.atomic():
            if chave:
                existente = (
                    TarefaOperacional.objects.filter(chave_idempotencia=chave)
                    .exclude(estado="falha")
                    .order_by("-criado_em")
                    .first()
                )
                if existente is not None:
                    return existente

            conflito = TarefaOperacional.objects.filter(
                servidor=servidor,
                servico=servico,
                estado__in=("solicitada", "em_execucao"),
            ).exists()
            if conflito:
                raise ErroConflitoTarefa(
                    f"Já existe uma operação em andamento para o serviço {servico} em {servidor}."
                )

            tarefa = TarefaOperacional.objects.create(
                usuario=usuario if (usuario is not None and getattr(usuario, "is_authenticated", False)) else None,
                usuario_nome=usuario_nome,
                perfil=perfil_nome,
                servidor=servidor,
                servico=servico,
                acao=acao,
                parametros=params_limpos,
                estado="solicitada",
                chave_idempotencia=chave,
            )

    registrar_auditoria(
        request=request,
        usuario=usuario,
        usuario_nome=usuario_nome,
        perfil=perfil_nome,
        recurso=f"tarefa.{servico}",
        acao=acao,
        resultado="solicitada",
        correlacao=str(tarefa.id),
        detalhes={"servidor": servidor, "parametros": params_limpos},
    )
    iniciar_executor()
    _fila.put(str(tarefa.id))
    return tarefa
