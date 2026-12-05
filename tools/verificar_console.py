"""Verificações de aceitação do console (Parte 1). Uso: python3 tools/verificar_console.py

Variáveis de ambiente: CONSOLE_URL (padrão http://192.168.100.10:8000), ADM_USER/ADM_PASS,
OP_USER/OP_PASS, LEI_USER/LEI_PASS. As senhas nunca ficam no código.
"""

import hashlib
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

BASE = os.environ.get("CONSOLE_URL", "http://192.168.100.10:8000")
USUARIOS = {
    "adm": (os.environ.get("ADM_USER", "administrador"), os.environ.get("ADM_PASS", "")),
    "op": (os.environ.get("OP_USER", "operador1"), os.environ.get("OP_PASS", "")),
    "lei": (os.environ.get("LEI_USER", "leitor1"), os.environ.get("LEI_PASS", "")),
}
falhas = 0


class Cliente:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()

        class SemRedirecionar(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        self.abridor = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), SemRedirecionar
        )

    def token(self):
        return next((c.value for c in self.jar if c.name == "csrftoken"), "")

    def req(self, metodo, caminho, dados=None, arquivo=None, csrf=True):
        cab, corpo = {"Accept": "application/json"}, None
        if csrf:
            cab["X-CSRFToken"] = self.token()
        if arquivo:
            lim, (nome, conteudo) = uuid.uuid4().hex, arquivo
            corpo = (
                (
                    f'--{lim}\r\nContent-Disposition: form-data; name="arquivo"; filename="{nome}"\r\n'
                    f"Content-Type: application/octet-stream\r\n\r\n"
                ).encode()
                + conteudo
                + f"\r\n--{lim}--\r\n".encode()
            )
            cab["Content-Type"] = f"multipart/form-data; boundary={lim}"
        elif dados is not None:
            corpo = urllib.parse.urlencode(dados).encode()
        try:
            r = self.abridor.open(
                urllib.request.Request(BASE + caminho, corpo, cab, method=metodo), timeout=60
            )
        except urllib.error.HTTPError as e:
            r = e
        bruto = r.read()
        try:
            dados_json = json.loads(bruto)
        except ValueError:
            dados_json = None
        return r.code, dados_json, bruto, r.headers

    def entrar(self, usuario, senha):
        self.req("GET", "/login/")
        corpo = {"username": usuario, "password": senha, "csrfmiddlewaretoken": self.token()}
        return self.req("POST", "/login/", corpo)[0] == 302


def ck(titulo, condicao, detalhe=""):
    global falhas
    falhas += 0 if condicao else 1
    print(("PASS  " if condicao else "FAIL  ") + titulo + (f"  [{detalhe}]" if detalhe != "" else ""))


def sessao(papel):
    c = Cliente()
    ck(f"login do perfil {papel}", c.entrar(*USUARIOS[papel]))
    return c


def main():
    print(f"== Verificação do console em {BASE}\n")
    print("-- 1. Sessão e métricas reais")
    anonimo = Cliente()
    st, j, _, h = anonimo.req("GET", "/api/visao-geral/")
    ck("API sem sessão responde 401", st == 401, st)
    adm = sessao("adm")
    time.sleep(12)  # dá tempo para o coletor produzir amostras
    st, j, _, _ = adm.req("GET", "/api/visao-geral/")
    m = j["metricas"]
    ck(
        "métricas CPU/memória/disco/uptime",
        st == 200 and m and m["uptime_s"] > 0,
        f"cpu={m['cpu_pct']}% mem={m['mem']['pct']}%",
    )
    ck(
        "coleta atualizada (não desatualizada)",
        not j["coleta"]["desatualizado"],
        f"idade={j['coleta']['idade_s']}s",
    )
    ck(
        "5 serviços com estado e teste de protocolo",
        len(j["servicos"]) == 5 and all(s["teste"]["ok"] for s in j["servicos"]),
    )

    print("\n-- 2. HTTP")
    st, j, _, _ = adm.req("GET", "/api/http/testar/")
    ck(
        "teste HTTP: código, duração, instante e ponto de medição",
        j["codigo"] == 200 and j["duracao_ms"] is not None,
        f"{j['codigo']} {j['duracao_ms']} ms {j['instante']} {j['ponto']}",
    )

    print("\n-- 3. FTP, download e publicação HTTP")
    conteudo = b"console N2 - arquivo de verificacao\n" * 300
    nome = f"verificacao_{uuid.uuid4().hex[:6]}.txt"
    st, j, _, _ = adm.req("POST", "/api/arquivos/enviar/", arquivo=(nome, conteudo))
    ck(
        "envio pelo painel (FTP real)",
        st == 200 and j["integridade"]["integro"],
        j and j.get("resposta_ftp"),
    )
    st, j, _, _ = adm.req("GET", "/api/arquivos/")
    ck("arquivo aparece na listagem", any(a["nome"] == nome for a in j["arquivos"]))
    st, _, bruto, _ = adm.req("GET", f"/arquivos/baixar/{nome}/")
    ck(
        "download idêntico ao enviado (SHA-256)",
        hashlib.sha256(bruto).digest() == hashlib.sha256(conteudo).digest(),
    )
    st, j, _, _ = adm.req("GET", f"/api/arquivos/{nome}/integridade/")
    ck(
        "publicação HTTP localizada e idêntica",
        j["http"]["codigo"] == 200 and j["http_igual_ftp"],
        j["http"]["url"],
    )
    st, j, _, _ = adm.req("POST", "/api/arquivos/enviar/", arquivo=("script.sh", b"echo oi"))
    ck("tipo não permitido é recusado", st == 400 and j["erro"] == "tipo_invalido")

    print("\n-- 4. E-mail: envio, leitura, resposta e Enviados")
    assunto = "Teste N2 " + uuid.uuid4().hex[:6]
    st, j, _, _ = adm.req(
        "POST",
        "/api/email/enviar/",
        {
            "conta": "aluno",
            "para": "suporte@empresa.test",
            "assunto": assunto,
            "corpo": "Mensagem de verificação.",
        },
    )
    ck(
        "SMTP aceitou, entregue ao destinatário e cópia em Enviados",
        st == 200 and j["copia"]["ok"] and j["entregas"][0]["na_caixa"],
        j and j["smtp"]["resposta"],
    )
    st, j, _, _ = adm.req("GET", "/api/email/mensagens/?conta=suporte&pasta=INBOX")
    uid = next((m["uid"] for m in j["mensagens"] if m["assunto"] == assunto), None)
    ck("IMAP lista a mensagem na caixa do suporte", uid is not None)
    st, j, _, _ = adm.req("GET", f"/api/email/mensagem/?conta=suporte&pasta=INBOX&uid={uid}")
    ck("IMAP abre a mensagem", st == 200 and "verificação" in j["corpo"])
    resp = {
        "conta": "suporte",
        "para": "aluno@empresa.test",
        "assunto": "Re: " + assunto,
        "corpo": "Resposta.",
        "em_resposta": j["message_id"],
    }
    ck("resposta enviada", adm.req("POST", "/api/email/enviar/", resp)[0] == 200)
    nova = sessao("adm")  # nova sessão: as mensagens vêm do servidor IMAP
    st, j, _, _ = nova.req("GET", "/api/email/mensagens/?conta=aluno&pasta=ENVIADOS")
    ck("Enviados persiste após nova sessão", any(m["assunto"] == assunto for m in j["mensagens"]))
    st, j, _, _ = adm.req(
        "POST",
        "/api/email/enviar/",
        {"conta": "aluno", "para": "x@gmail.com", "assunto": "a", "corpo": "b"},
    )
    ck("destinatário fora do domínio é recusado", st == 400 and j["erro"] == "destinatario_invalido")

    print("\n-- 5. SSH: identificar, alterar e restaurar o hostname")
    st, j, _, _ = adm.req("GET", "/api/ssh/identificar/")
    ck(
        "identificação por SSH (chave do servidor verificada)",
        st == 200 and j["servidor"]["impressao_digital"].startswith("SHA256:"),
        j["servidor"]["impressao_digital"],
    )
    original = adm.req("GET", "/api/ssh/hostname/")[1]["estatico"]
    st, j, _, _ = adm.req("POST", "/api/ssh/hostname/alterar/", {"nome": "servidor-n2-teste"})
    ck(
        "hostname alterado e confirmado",
        st == 200 and j["atual"] == "servidor-n2-teste",
        f"{j.get('anterior')} -> {j.get('atual')}",
    )
    st, j, _, _ = adm.req("POST", "/api/ssh/hostname/restaurar/")
    ck(
        "hostname restaurado ao valor original",
        st == 200 and j["atual"] == original,
        f"{j.get('anterior')} -> {j.get('atual')}",
    )
    st, j, _, _ = adm.req("POST", "/api/ssh/hostname/alterar/", {"nome": "nome invalido;id"})
    ck("nome inválido é recusado", st == 400 and j["erro"] == "hostname_invalido")

    print("\n-- 6. Logs e tratamento de erro")
    st, j, _, _ = adm.req("GET", "/api/logs/?servico=apache&linhas=5")
    ck("logs do Apache (limite de linhas)", st == 200 and len(j["linhas"]) <= 5, j and j["origem"])
    st, j, _, _ = adm.req("GET", "/api/logs/?servico=../../etc/shadow&linhas=5")
    ck(
        "serviço de log inexistente é recusado sem detalhes internos",
        st == 400 and "etc" not in j["mensagem"],
    )

    print("\n-- 7. Permissões no backend (rotas acessadas diretamente)")
    lei, op = sessao("lei"), sessao("op")
    ck("leitor: upload => 403", lei.req("POST", "/api/arquivos/enviar/", arquivo=("a.txt", b"x"))[0] == 403)
    ck(
        "leitor: envio de e-mail => 403",
        lei.req(
            "POST",
            "/api/email/enviar/",
            {"conta": "suporte", "para": "aluno@empresa.test", "assunto": "a", "corpo": "b"},
        )[0]
        == 403,
    )
    ck(
        "leitor: alterar hostname => 403",
        lei.req("POST", "/api/ssh/hostname/alterar/", {"nome": "x"})[0] == 403,
    )
    ck(
        "leitor: conta de e-mail não autorizada => 403",
        lei.req("GET", "/api/email/mensagens/?conta=aluno&pasta=INBOX")[0] == 403,
    )
    ck("leitor: consulta permitida => 200", lei.req("GET", "/api/arquivos/")[0] == 200)
    ck(
        "operador: conta de e-mail não autorizada => 403",
        op.req(
            "POST",
            "/api/email/enviar/",
            {"conta": "suporte", "para": "aluno@empresa.test", "assunto": "a", "corpo": "b"},
        )[0]
        == 403,
    )
    ck(
        "operador: alterar hostname => 403",
        op.req("POST", "/api/ssh/hostname/alterar/", {"nome": "x"})[0] == 403,
    )
    ck(
        "POST sem token CSRF => 403",
        adm.req("POST", "/api/arquivos/enviar/", arquivo=("c.txt", b"x"), csrf=False)[0] == 403,
    )
    print(f"\nRESUMO: {falhas} falha(s)")
    return 1 if falhas else 0


if __name__ == "__main__":
    sys.exit(main())
