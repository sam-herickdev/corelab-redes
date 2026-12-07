"""Configuração do Console N2 (Redes II).

Tudo o que é sensível ou muda de ambiente para ambiente vem de variáveis de
ambiente, carregadas de /etc/console/console.env (fora do repositório).
"""

import json
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def env(nome, padrao=None):
    return os.environ.get(nome, padrao)


def env_bool(nome, padrao=False):
    return str(env(nome, padrao)).strip().lower() in ("1", "true", "sim", "yes")


def env_lista(nome, padrao=""):
    return [x.strip() for x in env(nome, padrao).split(",") if x.strip()]


# --- Núcleo do Django -------------------------------------------------------
SECRET_KEY = env("CONSOLE_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("Defina CONSOLE_SECRET_KEY em /etc/console/console.env")
DEBUG = env_bool("CONSOLE_DEBUG", False)
ALLOWED_HOSTS = env_lista("CONSOLE_ALLOWED_HOSTS", "192.168.100.10,console.empresa.test,localhost")
CSRF_TRUSTED_ORIGINS = env_lista("CONSOLE_CSRF_ORIGINS")
ROOT_URLCONF = "console.urls"
WSGI_APPLICATION = "console.wsgi.application"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "painel",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "painel.middleware.ControleSessaoMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "painel.permissoes.contexto",
            ]
        },
    }
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": env("CONSOLE_DB", "/var/lib/console/db.sqlite3"),
    }
}

# Senhas: PBKDF2-SHA256 (padrão do Django) + validadores de qualidade
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 8},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "pt-br"
TIME_ZONE = "America/Fortaleza"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedStaticFilesStorage"},
}

# --- Sessão, cookies, rate limiting e segurança HTTPS ------------------------
HTTPS = env_bool("CONSOLE_HTTPS", False)
SESSAO_INATIVIDADE_SEGUNDOS = int(env("CONSOLE_SESSAO_INATIVIDADE_SEGUNDOS", 1800))  # 30 min sem uso
SESSAO_ABSOLUTA_SEGUNDOS = int(env("CONSOLE_SESSAO_ABSOLUTA_SEGUNDOS", 14400))  # 4 h teto absoluto
SESSION_COOKIE_AGE = SESSAO_ABSOLUTA_SEGUNDOS
SESSION_SAVE_EVERY_REQUEST = False  # controle fino feito por ControleSessaoMiddleware
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = HTTPS
CSRF_COOKIE_SECURE = HTTPS
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
if HTTPS:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_HSTS_SECONDS = int(env("CONSOLE_HSTS_SECONDS", 3600))
    SECURE_SSL_REDIRECT = env_bool("CONSOLE_SSL_REDIRECT", False)

LOGIN_MAX_TENTATIVAS = int(env("CONSOLE_LOGIN_MAX_TENTATIVAS", 5))
LOGIN_JANELA_SEGUNDOS = int(env("CONSOLE_LOGIN_JANELA_SEGUNDOS", 300))
LOGIN_BLOQUEIO_SEGUNDOS = int(env("CONSOLE_LOGIN_BLOQUEIO_SEGUNDOS", 300))

LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "visao-geral"
LOGOUT_REDIRECT_URL = "login"

# Uploads: limite aplicado também pelo Django, antes das nossas validações
ARQUIVOS_TAMANHO_MAX = int(env("CONSOLE_UPLOAD_MAX_BYTES", 10 * 1024 * 1024))
DATA_UPLOAD_MAX_MEMORY_SIZE = 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024
FILE_UPLOAD_PERMISSIONS = 0o600

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"simples": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "simples"}},
    "root": {"handlers": ["console"], "level": "INFO"},
    "loggers": {"paramiko": {"level": "WARNING"}},
}

# --- Parâmetros do laboratório (valores padrão = ambiente da N1) ---------------
SERVIDOR = {
    "nome": env("CONSOLE_SERVIDOR_NOME", "Debian"),
    "ip": env("CONSOLE_SERVIDOR_IP", "192.168.100.10"),
}
INTERVALO_COLETA = int(env("CONSOLE_INTERVALO_S", 5))  # métricas e estados
INTERVALO_HTTP = int(env("CONSOLE_INTERVALO_HTTP_S", 15))  # teste HTTP periódico
INTERVALO_PROTOCOLOS = int(env("CONSOLE_INTERVALO_PROTO_S", 30))  # banners TCP

HTTP_URL_TESTE = env("CONSOLE_HTTP_URL", "http://site.empresa.test/")
HTTP_URL_ARQUIVOS = env("CONSOLE_HTTP_ARQUIVOS", "http://site.empresa.test/arquivos/")
DISCO_ARQUIVOS = env("CONSOLE_DISCO_ARQUIVOS", "/srv/portal/arquivos")

# Serviços monitorados: unidade(s) systemd, porta e protocolo do teste de banner
SERVICOS = [
    {
        "chave": "apache",
        "rotulo": "Apache · HTTP",
        "aba": "http",
        "unidades": ["apache2.service"],
        "porta": 80,
        "proto": "http",
    },
    {
        "chave": "vsftpd",
        "rotulo": "vsftpd · FTP",
        "aba": "ftp",
        "unidades": ["vsftpd.service"],
        "porta": 21,
        "proto": "ftp",
    },
    {
        "chave": "postfix",
        "rotulo": "Postfix · SMTP",
        "aba": "email",
        "unidades": ["postfix.service", "postfix@-.service"],
        "porta": 25,
        "proto": "smtp",
    },
    {
        "chave": "dovecot",
        "rotulo": "Dovecot · IMAP",
        "aba": "email",
        "unidades": ["dovecot.service"],
        "porta": 143,
        "proto": "imap",
    },
    {
        "chave": "ssh",
        "rotulo": "OpenSSH · SSH",
        "aba": "ssh",
        "unidades": ["ssh.service"],
        "porta": 22,
        "proto": "ssh",
    },
    {
        "chave": "dns",
        "rotulo": "BIND 9 · DNS",
        "aba": "dns",
        "unidades": ["named.service", "bind9.service"],
        "porta": 53,
        "proto": "dns",
    },
    {
        "chave": "dhcp",
        "rotulo": "Kea · DHCPv4",
        "aba": "dhcp",
        "unidades": ["kea-dhcp4-server.service"],
        "porta": 67,
        "proto": "dhcp",
    },
    {
        "chave": "netflow",
        "rotulo": "NetFlow · Fluxos",
        "aba": "netflow",
        "unidades": ["console-nfcapd.service"],
        "porta": 2055,
        "proto": "netflow",
    },
]

# FTP (usa o endereço do vsftpd da N1, mesmo com o backend no próprio Debian)
FTP = {
    "host": SERVIDOR["ip"],
    "porta": int(env("CONSOLE_FTP_PORTA", 21)),
    "usuario": env("CONSOLE_FTP_USER", "ftpuser"),
    "senha": env("CONSOLE_FTP_PASSWORD", ""),
    "diretorio": env("CONSOLE_FTP_DIR", "/arquivos"),
    "timeout": 10,
}
ARQUIVOS_EXTENSOES = {e.lower() for e in env_lista("CONSOLE_UPLOAD_EXTENSOES", ".pdf,.txt,.png,.jpg,.csv")}

# E-mail: SMTP/IMAP sem TLS (laboratório isolado). Contas em arquivo JSON à parte.
SMTP = {"host": SERVIDOR["ip"], "porta": int(env("CONSOLE_SMTP_PORTA", 25)), "timeout": 10}
IMAP = {"host": SERVIDOR["ip"], "porta": int(env("CONSOLE_IMAP_PORTA", 143)), "timeout": 10}
EMAIL_DOMINIOS_PERMITIDOS = {d.lower() for d in env_lista("CONSOLE_EMAIL_DOMINIOS", "empresa.test")}
EMAIL_HELO = env("CONSOLE_EMAIL_HELO", "console.empresa.test")


def _carregar_contas():
    caminho = env("CONSOLE_CONTAS_EMAIL", "/etc/console/contas_email.json")
    try:
        with open(caminho, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


CONTAS_EMAIL = _carregar_contas()

# SSH: conta técnica, chave privada e known_hosts fora do repositório
SSH = {
    "host": SERVIDOR["ip"],
    "porta": int(env("CONSOLE_SSH_PORTA", 22)),
    "usuario": env("CONSOLE_SSH_USER", "consolesvc"),
    "chave": env("CONSOLE_SSH_KEY", "/etc/console/ssh/console_ed25519"),
    "known_hosts": env("CONSOLE_SSH_KNOWN_HOSTS", "/etc/console/ssh/known_hosts"),
    "timeout": 8,
}

# Agente local privilegiado (independente de SSH e Apache, escutando apenas em 127.0.0.1)
AGENTE_URL = env("CONSOLE_AGENTE_URL", "http://127.0.0.1:8765").rstrip("/")
AGENTE_TOKEN = env("CONSOLE_AGENTE_TOKEN", "").strip()

# Laboratório Virtual sob Demanda / VDI (agente no host físico Windows via rede Host-Only)
VDI_AGENTE_URL = env("CONSOLE_VDI_URL", "http://192.168.56.1:8780").rstrip("/")
VDI_AGENTE_TOKEN = env("CONSOLE_VDI_TOKEN", "").strip()
VDI_IMAGENS = env_lista("CONSOLE_VDI_IMAGENS", "BASE-LINUX-v1")
VDI_PERFIS = {
    "leve": {"rotulo": "Leve (1 vCPU · 1,5 GiB)", "cpus": 1, "ram_mb": 1536},
    "padrao": {"rotulo": "Padrão (2 vCPUs · 2,5 GiB)", "cpus": 2, "ram_mb": 2560},
}
VDI_COTA_USUARIO = int(env("CONSOLE_VDI_COTA_USUARIO", 2))
VDI_MAX_INSTANCIAS = int(env("CONSOLE_VDI_MAX_INSTANCIAS", 3))
VDI_MAX_RAM_TOTAL_MB = int(env("CONSOLE_VDI_MAX_RAM_TOTAL_MB", 5120))

# Logs técnicos: serviço -> unidade do journal e/ou arquivo
LOGS = {
    "apache": {"rotulo": "Apache (acesso)", "arquivo": "/var/log/apache2/access.log"},
    "apache-erro": {
        "rotulo": "Apache (erros)",
        "arquivo": "/var/log/apache2/error.log",
        "unidade": "apache2.service",
    },
    "vsftpd": {"rotulo": "vsftpd", "unidade": "vsftpd.service", "arquivo": "/var/log/vsftpd.log"},
    "postfix": {"rotulo": "Postfix", "unidade": "postfix@-.service", "arquivo": "/var/log/mail.log"},
    "dovecot": {"rotulo": "Dovecot", "unidade": "dovecot.service"},
    "ssh": {"rotulo": "OpenSSH", "unidade": "ssh.service"},
    "dns": {"rotulo": "BIND 9 (DNS)", "arquivo": None, "unidade": "named.service"},
    "dhcp": {"rotulo": "Kea (DHCPv4)", "arquivo": None, "unidade": "kea-dhcp4-server.service"},
    "netflow": {"rotulo": "NetFlow (nfcapd)", "arquivo": None, "unidade": "console-nfcapd.service"},
}
