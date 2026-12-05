"""SSH real (paramiko): operações predefinidas, chave fora do repositório, servidor verificado."""

import base64
import hashlib
import logging
import re

import paramiko
from django.conf import settings

from .erros import ErroConsole

log = logging.getLogger("painel.ssh")
NOME_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$")


def validar_hostname(nome):
    nome = (nome or "").strip()
    if not NOME_HOST.match(nome) or ".." in nome:
        raise ErroConsole(
            "Nome inválido: use de 1 a 63 caracteres entre letras, números, ponto e hífen "
            "(sem começar ou terminar com símbolo).",
            "hostname_invalido",
        )
    return nome


def _impressao_digital(chave):
    return "SHA256:" + base64.b64encode(hashlib.sha256(chave.asbytes()).digest()).decode().rstrip("=")


def _chave_valor(texto):
    return dict(l.split("=", 1) for l in texto.splitlines() if "=" in l)


def executar(operacao, argumento=None):
    """Executa UMA operação da lista fixa. Nenhum texto do usuário vira comando de shell:
    o servidor só aceita o comando forçado (console-gateway), que valida tudo de novo."""
    if operacao in ("identificar", "hostname-ler"):
        comando = operacao
    elif operacao == "hostname-definir":
        comando = "hostname-definir " + validar_hostname(argumento)
    else:
        raise ErroConsole("Operação SSH não permitida.", "ssh_operacao")
    cfg, cliente = settings.SSH, paramiko.SSHClient()
    try:
        cliente.load_host_keys(cfg["known_hosts"])  # só chaves previamente confiáveis
        cliente.set_missing_host_key_policy(paramiko.RejectPolicy())
        cliente.connect(
            cfg["host"],
            port=cfg["porta"],
            username=cfg["usuario"],
            key_filename=cfg["chave"],
            look_for_keys=False,
            allow_agent=False,
            timeout=cfg["timeout"],
            banner_timeout=cfg["timeout"],
            auth_timeout=cfg["timeout"],
        )
        chave_srv = cliente.get_transport().get_remote_server_key()
        _, out, err = cliente.exec_command(comando, timeout=cfg["timeout"])
        saida = out.read(65536).decode("utf-8", "replace")
        erro = err.read(65536).decode("utf-8", "replace")
        status = out.channel.recv_exit_status()
    except paramiko.BadHostKeyException as e:
        raise ErroConsole(
            "A identidade do servidor SSH NÃO confere com a chave confiável (known_hosts).", "ssh_hostkey"
        ) from e
    except paramiko.AuthenticationException as e:
        raise ErroConsole("O servidor SSH recusou a autenticação da conta técnica.", "ssh_auth") from e
    except FileNotFoundError as e:
        raise ErroConsole("Arquivo de chave ou known_hosts do console não encontrado.", "ssh_config") from e
    except (paramiko.SSHException, OSError) as e:
        if "known_hosts" in str(e):
            raise ErroConsole(
                "Servidor ausente do known_hosts: identidade não verificada.", "ssh_hostkey"
            ) from e
        log.warning("falha SSH: %s", e.__class__.__name__)
        raise ErroConsole(
            "Sem comunicação SSH com o servidor (tempo esgotado ou conexão recusada).", "ssh_indisponivel"
        ) from e
    finally:
        cliente.close()
    if status != 0:
        raise ErroConsole(
            f"A operação remota terminou com erro (código {status}): {erro.strip()[:200]}", "ssh_comando"
        )
    return {
        "saida": _chave_valor(saida),
        "aviso": erro.strip()[:300],
        "usuario_remoto": cfg["usuario"],
        "servidor": {
            "host": cfg["host"],
            "algoritmo": chave_srv.get_name(),
            "impressao_digital": _impressao_digital(chave_srv),
        },
    }


def hostname_estatico():
    saida = executar("hostname-ler")["saida"]
    return saida.get("estatico", ""), saida.get("arquivo", "")
