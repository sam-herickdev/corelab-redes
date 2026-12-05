"""Integração FTP: envio, listagem, download e conferência de integridade (SHA-256)."""

import hashlib
import logging
import os
import re
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from ftplib import FTP, all_errors, error_perm

from django.conf import settings

from .erros import ErroConsole

log = logging.getLogger("painel.ftp")
NOME_VALIDO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


def normalizar_nome(original):
    """Remove caminho, acentos e qualquer caractere fora de [A-Za-z0-9._-]."""
    base = os.path.basename((original or "").replace("\\", "/"))
    base = unicodedata.normalize("NFKD", base).encode("ascii", "ignore").decode()
    return re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")[:100]


def validar_nome(nome, checar_extensao=True):
    if not NOME_VALIDO.match(nome) or ".." in nome:
        raise ErroConsole(
            "Nome de arquivo inválido. Use letras, números, ponto, hífen e sublinhado.", "nome_invalido"
        )
    if checar_extensao and os.path.splitext(nome)[1].lower() not in settings.ARQUIVOS_EXTENSOES:
        aceitas = ", ".join(sorted(settings.ARQUIVOS_EXTENSOES))
        raise ErroConsole(f"Tipo de arquivo não permitido. Aceitos: {aceitas}.", "tipo_invalido")
    return nome


@contextmanager
def conexao():
    """Abre sessão FTP passiva no diretório permitido e sempre a encerra."""
    cfg = settings.FTP
    ftp = FTP()
    try:
        ftp.connect(cfg["host"], cfg["porta"], timeout=cfg["timeout"])
        ftp.login(cfg["usuario"], cfg["senha"])
        ftp.set_pasv(True)
        ftp.cwd(cfg["diretorio"])
        yield ftp
    except error_perm as e:
        log.warning("FTP recusou a operação: %s", str(e)[:60])
        raise ErroConsole("O servidor FTP recusou a operação (login ou permissão).", "ftp_recusado") from e
    except all_errors as e:
        log.warning("falha de comunicação FTP: %s", e.__class__.__name__)
        raise ErroConsole(
            "Sem comunicação com o servidor FTP (tempo esgotado ou conexão recusada).", "ftp_indisponivel"
        ) from e
    finally:
        if ftp.sock is not None:
            try:
                ftp.quit()
            except all_errors:
                ftp.close()


def url_publicada(nome):
    return settings.HTTP_URL_ARQUIVOS + urllib.parse.quote(nome)


def _listar_nomes(ftp):
    """Lista nomes no diretório atual; trata 550 (diretório vazio no vsftpd) como lista vazia."""
    try:
        return ftp.nlst()
    except error_perm as e:
        if str(e).startswith("550"):
            return []
        raise


def listar():
    itens = []
    with conexao() as ftp:
        for nome in sorted(_listar_nomes(ftp))[:200]:
            nome = os.path.basename(nome)
            if not NOME_VALIDO.match(nome):
                continue
            try:
                tamanho = ftp.size(nome)
                mdtm = ftp.voidcmd("MDTM " + nome)[4:].strip()
                quando = datetime.strptime(mdtm, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).isoformat()
            except (error_perm, ValueError):
                continue  # diretório ou item sem permissão
            itens.append(
                {"nome": nome, "tamanho": tamanho, "modificado": quando, "url": url_publicada(nome)}
            )
    return itens


def sha256_arquivo(arquivo):
    h = hashlib.sha256()
    for bloco in iter(lambda: arquivo.read(65536), b""):
        h.update(bloco)
    arquivo.seek(0)
    return h.hexdigest()


def enviar(nome, arquivo, tamanho, progresso=None):
    """STOR via FTP real. `progresso(pct)` é chamado a cada bloco enviado."""
    enviado = 0

    def contar(bloco):
        nonlocal enviado
        enviado += len(bloco)
        if progresso:
            progresso(enviado * 100 / max(tamanho, 1))

    with conexao() as ftp:
        existia = nome in [os.path.basename(n) for n in _listar_nomes(ftp)]
        resposta = ftp.storbinary(f"STOR {nome}", arquivo, blocksize=65536, callback=contar)
    return {"resposta": resposta, "substituiu": existia}


def sha256_ftp(nome):
    h, total = hashlib.sha256(), 0

    def acumular(bloco):
        nonlocal total
        h.update(bloco)
        total += len(bloco)

    with conexao() as ftp:
        try:
            ftp.retrbinary(f"RETR {nome}", acumular, blocksize=65536)
        except error_perm as e:
            raise ErroConsole("Arquivo não encontrado no servidor FTP.", "nao_encontrado") from e
    return h.hexdigest(), total


def sha256_http(nome):
    """Baixa o arquivo pela publicação do Apache (sem cópia manual) e calcula o hash."""
    url = url_publicada(nome)
    h, total = hashlib.sha256(), 0
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            for bloco in iter(lambda: r.read(65536), b""):
                h.update(bloco)
                total += len(bloco)
            return {"url": url, "codigo": r.status, "sha256": h.hexdigest(), "tamanho": total}
    except urllib.error.HTTPError as e:
        return {"url": url, "codigo": e.code, "sha256": None, "tamanho": None}
    except OSError:
        return {"url": url, "codigo": None, "sha256": None, "tamanho": None}


def conferir_integridade(nome, sha_local=None):
    sha_ftp, tam_ftp = sha256_ftp(nome)
    http = sha256_http(nome)
    r = {
        "nome": nome,
        "sha_local": sha_local,
        "sha_ftp": sha_ftp,
        "tamanho_ftp": tam_ftp,
        "http": http,
        "ftp_igual_local": None if sha_local is None else sha_local == sha_ftp,
        "http_igual_ftp": None if http["sha256"] is None else http["sha256"] == sha_ftp,
    }
    r["integro"] = r["ftp_igual_local"] is not False and r["http_igual_ftp"] is True
    return r


def baixar(nome):
    """Recupera o arquivo via FTP para um temporário (devolvido já posicionado no início)."""
    validar_nome(nome, checar_extensao=False)
    destino = tempfile.SpooledTemporaryFile(max_size=2 * 1024 * 1024)
    try:
        with conexao() as ftp:
            try:
                ftp.retrbinary(f"RETR {nome}", destino.write, blocksize=65536)
            except error_perm as e:
                raise ErroConsole("Arquivo não encontrado no servidor FTP.", "nao_encontrado") from e
    except Exception:
        destino.close()
        raise
    destino.seek(0)
    return destino
