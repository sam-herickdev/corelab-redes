"""E-mail: envio por SMTP, leitura por IMAP e cópia da mensagem em Enviados."""

import email
import email.policy
import imaplib
import logging
import re
import smtplib
import time
from contextlib import contextmanager
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from django.conf import settings

from .erros import ErroConsole

log = logging.getLogger("painel.correio")
ENDERECO = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,200})$")
NOMES_ENVIADOS = ("Sent", "Enviados", "Sent Items", "Itens Enviados", "INBOX.Sent")


def contas_publicas(chaves):
    """Dados da conta sem a senha (é isso que vai para a interface)."""
    return [
        {"chave": k, "endereco": settings.CONTAS_EMAIL[k]["endereco"]}
        for k in chaves
        if k in settings.CONTAS_EMAIL
    ]


def _q(texto):
    return '"' + texto.replace("\\", "\\\\").replace('"', '\\"') + '"'


# --- SMTP ----------------------------------------------------------------------
def validar_destinatarios(texto):
    brutos = list(dict.fromkeys(x for x in re.split(r"[,;\s]+", texto or "") if x))
    if not 1 <= len(brutos) <= 5:
        raise ErroConsole("Informe de 1 a 5 destinatários.", "destinatarios")
    for a in brutos:
        m = ENDERECO.match(a)
        if not m or m.group(1).lower() not in settings.EMAIL_DOMINIOS_PERMITIDOS:
            raise ErroConsole(f"Destinatário não permitido: {a[:80]}", "destinatario_invalido")
    return brutos


def montar_mensagem(remetente, destinatarios, assunto, corpo, em_resposta=None):
    assunto, corpo = (assunto or "").strip(), (corpo or "").strip()
    if not assunto or len(assunto) > 200 or re.search(r"[\r\n]", assunto):
        raise ErroConsole("Assunto obrigatório, com até 200 caracteres e em uma linha.", "assunto")
    if not corpo or len(corpo) > 20000:
        raise ErroConsole("Mensagem obrigatória, com até 20.000 caracteres.", "corpo")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = remetente, ", ".join(destinatarios), assunto
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=settings.EMAIL_HELO)
    if em_resposta and re.fullmatch(r"<[^<>\s]{1,200}>", em_resposta):
        msg["In-Reply-To"] = msg["References"] = em_resposta
    msg.set_content(corpo)
    return msg


def enviar_smtp(msg, remetente, destinatarios):
    """Entrega ao Postfix. Só retorna se o servidor ACEITOU a mensagem (250)."""
    cfg, dados = settings.SMTP, msg.as_bytes(policy=email.policy.SMTP)
    try:
        with smtplib.SMTP(
            cfg["host"], cfg["porta"], timeout=cfg["timeout"], local_hostname=settings.EMAIL_HELO
        ) as s:
            s.ehlo_or_helo_if_needed()
            codigo, _ = s.mail(remetente)
            if codigo != 250:
                raise ErroConsole("O servidor SMTP recusou o remetente.", "smtp_remetente")
            recusados = {}
            for d in destinatarios:
                codigo, resp = s.rcpt(d)
                if codigo not in (250, 251):
                    recusados[d] = resp.decode("utf-8", "replace")[:100]
            if len(recusados) == len(destinatarios):
                s.rset()
                raise ErroConsole("Todos os destinatários foram recusados pelo SMTP.", "smtp_destinatarios")
            codigo, resp = s.data(dados)
            if codigo != 250:
                raise ErroConsole("O servidor SMTP não aceitou o conteúdo da mensagem.", "smtp_dados")
    except ErroConsole:
        raise
    except (smtplib.SMTPException, OSError) as e:
        log.warning("falha SMTP: %s", e.__class__.__name__)
        raise ErroConsole(
            "Falha no envio: sem comunicação com o servidor SMTP.", "smtp_indisponivel"
        ) from e
    texto = resp.decode("utf-8", "replace")
    fila = re.search(r"queued as (\w+)", texto)
    return {
        "resposta": f"{codigo} {texto}",
        "fila_id": fila.group(1) if fila else None,
        "recusados": recusados,
    }


# --- IMAP ----------------------------------------------------------------------
@contextmanager
def imap(conta):
    dados = settings.CONTAS_EMAIL.get(conta)
    if not dados:
        raise ErroConsole("Conta de e-mail desconhecida.", "conta")
    m = None
    try:
        m = imaplib.IMAP4(settings.IMAP["host"], settings.IMAP["porta"], timeout=settings.IMAP["timeout"])
        m.login(dados["login"], dados["senha"])
        yield m
    except imaplib.IMAP4.error as e:
        log.warning("IMAP recusou: %s", str(e)[:60])
        raise ErroConsole("O servidor IMAP recusou a operação ou o login da conta.", "imap_recusado") from e
    except OSError as e:
        raise ErroConsole("Sem comunicação com o servidor IMAP.", "imap_indisponivel") from e
    finally:
        if m is not None:
            try:
                m.logout()
            except Exception:
                pass


def _pasta_enviados(m):
    """Descobre a pasta Enviados (atributo \\Sent ou nomes comuns); cria 'Sent' se faltar."""
    _, linhas = m.list()
    nomes, especial = [], None
    for linha in linhas or []:
        if not isinstance(linha, bytes):
            continue
        r = re.match(rb'\((?P<attrs>[^)]*)\) (?:"[^"]*"|NIL) (?P<nome>.+)$', linha)
        if not r:
            continue
        nome = r.group("nome").decode("ascii", "replace").strip().strip('"')
        nomes.append(nome)
        if b"\\Sent" in r.group("attrs"):
            especial = nome
    if especial:
        return especial
    for candidato in NOMES_ENVIADOS:
        for nome in nomes:
            if nome.lower() == candidato.lower():
                return nome
    m.create("Sent")
    m.subscribe("Sent")
    return "Sent"


def _resolver_pasta(m, pasta):
    if pasta == "INBOX":
        return "INBOX"
    if pasta == "ENVIADOS":
        return _pasta_enviados(m)
    raise ErroConsole("Pasta inválida.", "pasta")


def salvar_em_enviados(conta, msg):
    with imap(conta) as m:
        pasta = _pasta_enviados(m)
        tipo, _ = m.append(
            _q(pasta),
            "(\\Seen)",
            imaplib.Time2Internaldate(time.time()),
            msg.as_bytes(policy=email.policy.SMTP),
        )
        if tipo != "OK":
            raise ErroConsole("O servidor IMAP não gravou a cópia em Enviados.", "copia")
    return pasta


def listar(conta, pasta="INBOX", limite=30):
    itens = []
    with imap(conta) as m:
        tipo, _ = m.select(_q(_resolver_pasta(m, pasta)), readonly=True)
        if tipo != "OK":
            raise ErroConsole("Não foi possível abrir a pasta.", "pasta")
        _, dados = m.uid("SEARCH", None, "ALL")
        uids = dados[0].split() if dados and dados[0] else []
        total, uids = len(uids), uids[-limite:]
        if uids:
            campos = "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
            _, resp = m.uid("FETCH", b",".join(uids).decode(), campos)
            for parte in resp:
                if not isinstance(parte, tuple):
                    continue
                meta = parte[0].decode("utf-8", "replace")
                uid, flags = re.search(r"UID (\d+)", meta), re.search(r"FLAGS \(([^)]*)\)", meta)
                if not uid:
                    continue
                cab = email.message_from_bytes(parte[1], policy=email.policy.default)
                itens.append(
                    {
                        "uid": uid.group(1),
                        "lida": "\\Seen" in (flags.group(1) if flags else ""),
                        "de": str(cab["From"] or ""),
                        "para": str(cab["To"] or ""),
                        "assunto": str(cab["Subject"] or "(sem assunto)"),
                        "data": str(cab["Date"] or ""),
                        "message_id": str(cab["Message-ID"] or ""),
                    }
                )
    itens.sort(key=lambda i: int(i["uid"]), reverse=True)
    return {"total": total, "mensagens": itens}


def ler(conta, pasta, uid):
    if not re.fullmatch(r"\d{1,10}", uid or ""):
        raise ErroConsole("Identificador de mensagem inválido.", "uid")
    with imap(conta) as m:
        m.select(_q(_resolver_pasta(m, pasta)))
        _, resp = m.uid("FETCH", uid, "(BODY.PEEK[])")
        bruto = next((p[1] for p in resp or [] if isinstance(p, tuple)), None)
        if not bruto:
            raise ErroConsole("Mensagem não encontrada.", "nao_encontrada")
        m.uid("STORE", uid, "+FLAGS", "(\\Seen)")
    msg = email.message_from_bytes(bruto, policy=email.policy.default)
    parte, texto = msg.get_body(preferencelist=("plain", "html")), ""
    if parte is not None:
        try:
            texto = parte.get_content()
        except (LookupError, UnicodeDecodeError):
            texto = parte.get_payload(decode=True).decode("utf-8", "replace")
        if parte.get_content_type() == "text/html":
            texto = re.sub(r"<[^>]+>", "", texto)  # nunca renderizamos HTML recebido
        texto = texto.replace("\r\n", "\n")
    return {
        "uid": uid,
        "de": str(msg["From"] or ""),
        "para": str(msg["To"] or ""),
        "assunto": str(msg["Subject"] or "(sem assunto)"),
        "data": str(msg["Date"] or ""),
        "message_id": str(msg["Message-ID"] or ""),
        "corpo": texto,
        "anexos": [a.get_filename() or "(sem nome)" for a in msg.iter_attachments()],
    }


def contem_mensagem(conta, pasta, message_id, tentativas=8, espera=0.5):
    """Evidência independente: procura o Message-ID na caixa (aguarda a entrega local)."""
    with imap(conta) as m:
        m.select(_q(_resolver_pasta(m, pasta)), readonly=True)
        for _ in range(tentativas):
            m.noop()
            _, dados = m.uid("SEARCH", None, "HEADER", "Message-ID", _q(message_id))
            if dados and dados[0] and dados[0].split():
                return True
            time.sleep(espera)
    return False


def enviar_e_arquivar(conta, para, assunto, corpo, em_resposta=None):
    """SMTP primeiro; só depois a cópia. Falhas distintas, sem reenvio automático."""
    remetente = settings.CONTAS_EMAIL[conta]["endereco"]
    destinatarios = validar_destinatarios(para)
    msg = montar_mensagem(remetente, destinatarios, assunto, corpo, em_resposta)
    smtp = enviar_smtp(msg, remetente, destinatarios)  # ErroConsole = NADA foi aceito
    try:
        copia = {"ok": True, "pasta": salvar_em_enviados(conta, msg)}
    except ErroConsole as e:  # aceito pelo SMTP, cópia falhou
        copia = {"ok": False, "erro": e.mensagem}
    entregas = []
    for d in destinatarios:
        destino = next(
            (k for k, v in settings.CONTAS_EMAIL.items() if v["endereco"].lower() == d.lower()), None
        )
        try:
            achou = contem_mensagem(destino, "INBOX", msg["Message-ID"]) if destino else None
        except ErroConsole:
            achou = None
        entregas.append({"destinatario": d, "na_caixa": achou})
    return {"message_id": msg["Message-ID"], "smtp": smtp, "copia": copia, "entregas": entregas}
