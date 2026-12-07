"""Cliente HTTP para o Agente VDI no host físico Windows (VirtualBox/VBoxManage)."""

import json
import logging
import socket
import urllib.error
import urllib.request

from django.conf import settings

from .erros import ErroConsole

log = logging.getLogger("painel.vdi")
ESTADOS_ATIVOS_COTA = ("solicitada", "em_criacao", "iniciando", "disponivel", "desligada")
ESTADOS_RAM_ALOCADA = ("solicitada", "em_criacao", "iniciando", "disponivel")


def _requisicao(metodo, caminho, corpo=None, timeout=15):
    token = getattr(settings, "VDI_AGENTE_TOKEN", "")
    base = getattr(settings, "VDI_AGENTE_URL", "http://192.168.56.1:8780")
    if not token:
        raise ErroConsole(
            "Token do agente VDI não configurado (CONSOLE_VDI_TOKEN).", "vdi_config"
        )
    url = base + caminho
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    data = None
    if corpo is not None:
        data = json.dumps(corpo).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            bruto = resp.read().decode("utf-8", "replace")
            return json.loads(bruto) if bruto else {}
    except urllib.error.HTTPError as e:
        try:
            err_json = json.loads(e.read().decode("utf-8", "replace"))
        except ValueError:
            err_json = {}
        msg = err_json.get("mensagem") or f"O agente VDI retornou erro (HTTP {e.code})."
        if e.code == 401:
            raise ErroConsole("Falha de autenticação com o agente VDI.", "vdi_auth") from e
        if e.code == 404:
            raise ErroConsole(msg, "nao_encontrado") from e
        if e.code == 409:
            raise ErroConsole(msg, "conflito") from e
        if e.code == 400:
            raise ErroConsole(msg, err_json.get("erro", "vdi_invalido")) from e
        raise ErroConsole(msg, "vdi_comando") from e
    except (TimeoutError, socket.timeout) as e:
        raise TimeoutError("Tempo esgotado comunicando com o agente VDI no host Windows.") from e
    except (urllib.error.URLError, OSError) as e:
        log.warning("agente VDI indisponível: %s", e.__class__.__name__)
        raise ErroConsole(
            "Agente VDI indisponível no host Windows (verifique vdi_agente.ps1 e rede Host-Only).",
            "vdi_indisponivel",
        ) from e


def saude():
    return _requisicao("GET", "/saude", timeout=10)


def listar_vms():
    return _requisicao("GET", "/vms", timeout=15)


def criar_instancia(nome_vm, imagem_base, cpus, ram_mb, proprietario):
    return _requisicao(
        "POST",
        "/instancias/criar",
        {
            "nome_vm": nome_vm,
            "imagem_base": imagem_base,
            "cpus": int(cpus),
            "ram_mb": int(ram_mb),
            "proprietario": proprietario,
        },
        timeout=180,
    )


def iniciar_instancia(nome_vm):
    return _requisicao("POST", "/instancias/iniciar", {"nome_vm": nome_vm}, timeout=45)


def desligar_instancia(nome_vm, forcar=False):
    return _requisicao(
        "POST",
        "/instancias/desligar",
        {"nome_vm": nome_vm, "forcar": bool(forcar)},
        timeout=30,
    )


def excluir_instancia(nome_vm):
    return _requisicao("POST", "/instancias/excluir", {"nome_vm": nome_vm}, timeout=60)


def serializar_instancia(inst, pode_operar=False):
    return {
        "id": str(inst.id),
        "nome_vm": inst.nome_vm,
        "proprietario": inst.proprietario_nome,
        "imagem_base": inst.imagem_base,
        "perfil_nome": inst.perfil_nome,
        "cpus": inst.cpus,
        "ram_mb": inst.ram_mb,
        "estado": inst.estado,
        "ip_acesso": inst.ip_acesso,
        "porta_acesso": inst.porta_acesso,
        "protocolo_acesso": inst.protocolo_acesso,
        "erro_ultimo": inst.erro_ultimo,
        "criado_em": inst.criado_em.isoformat() if inst.criado_em else None,
        "atualizado_em": inst.atualizado_em.isoformat() if inst.atualizado_em else None,
        "pode_operar": pode_operar,
    }


def reconciliar_instancias():
    """Cruza InstanciaVDI no banco com VMs reais no VirtualBox do host Windows."""
    from ..models import InstanciaVDI

    dados = listar_vms()
    por_nome = {v["nome_vm"]: v for v in dados.get("instancias", []) if v.get("nome_vm")}
    atualizadas = 0
    ausentes = 0

    for inst in InstanciaVDI.objects.all():
        real = por_nome.get(inst.nome_vm)
        if real is None:
            if inst.estado == "em_exclusao":
                inst.delete()
                atualizadas += 1
            elif inst.estado not in ("solicitada", "em_criacao", "falha"):
                inst.estado = "falha"
                inst.erro_ultimo = "VM não encontrada no VirtualBox durante a reconciliação."
                inst.save(update_fields=["estado", "erro_ultimo", "atualizado_em"])
                ausentes += 1
            continue

        novo_estado = "disponivel" if real.get("estado") == "running" else "desligada"
        novo_ip = real.get("ip") or inst.ip_acesso
        if inst.estado != novo_estado or inst.ip_acesso != novo_ip:
            inst.estado = novo_estado
            inst.ip_acesso = novo_ip
            if novo_estado == "disponivel":
                inst.erro_ultimo = ""
            inst.save(update_fields=["estado", "ip_acesso", "erro_ultimo", "atualizado_em"])
            atualizadas += 1

    return {
        "atualizadas": atualizadas,
        "ausentes": ausentes,
        "total_host": len(por_nome),
        "imagem_base": dados.get("imagem_base", {}),
    }
