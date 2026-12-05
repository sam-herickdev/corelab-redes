import uuid

from django.conf import settings
from django.db import models


class ContaAutorizada(models.Model):
    """Quais contas de e-mail de teste cada usuário pode abrir (chave de contas_email.json)."""

    usuario = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="contas_email"
    )
    conta = models.CharField(max_length=40)

    class Meta:
        unique_together = ("usuario", "conta")
        # Permissões das operações de escrita: o administrador as concede por grupo ou usuário
        permissions = [
            ("enviar_arquivo", "Pode enviar arquivos ao FTP"),
            ("enviar_email", "Pode enviar e-mail por SMTP"),
            ("alterar_hostname", "Pode alterar e restaurar o nome do servidor por SSH"),
        ]

    def __str__(self):
        return f"{self.usuario} → {self.conta}"


class AlteracaoHostname(models.Model):
    """Guarda o nome original do Debian para a restauração, mesmo se o console reiniciar."""

    usuario = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    original = models.CharField(max_length=63)
    alterado_para = models.CharField(max_length=63)
    criado_em = models.DateTimeField(auto_now_add=True)
    restaurado_em = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"{self.original} → {self.alterado_para}"


class RegistroAuditoria(models.Model):
    """Trilha de auditoria persistente (imutável pela interface do painel)."""

    criado_em = models.DateTimeField(auto_now_add=True, db_index=True)
    usuario = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="registros_auditoria",
    )
    usuario_nome = models.CharField(max_length=150, db_index=True)
    perfil = models.CharField(max_length=32, blank=True, default="")
    recurso = models.CharField(max_length=80, db_index=True)
    acao = models.CharField(max_length=80, db_index=True)
    resultado = models.CharField(max_length=32, db_index=True)
    correlacao = models.CharField(max_length=64, db_index=True, blank=True, default="")
    ip_origem = models.CharField(max_length=64, blank=True, default="")
    detalhes = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-criado_em", "-id"]

    def __str__(self):
        return f"{self.criado_em:%Y-%m-%d %H:%M:%S} {self.usuario_nome} {self.recurso}.{self.acao} ({self.resultado})"


class TarefaOperacional(models.Model):
    """Fila e histórico persistente de operações administrativas no servidor."""

    ESTADOS = [
        ("solicitada", "Solicitada"),
        ("em_execucao", "Em execução"),
        ("concluida", "Concluída"),
        ("falha", "Falha"),
        ("resultado_desconhecido", "Resultado desconhecido"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    criado_em = models.DateTimeField(auto_now_add=True, db_index=True)
    iniciado_em = models.DateTimeField(null=True, blank=True)
    finalizado_em = models.DateTimeField(null=True, blank=True)
    usuario = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="tarefas",
    )
    usuario_nome = models.CharField(max_length=150)
    perfil = models.CharField(max_length=32, blank=True, default="")
    servidor = models.CharField(max_length=80, default="debian")
    servico = models.CharField(max_length=64, db_index=True)
    acao = models.CharField(max_length=64)
    parametros = models.JSONField(default=dict, blank=True)
    estado = models.CharField(max_length=32, choices=ESTADOS, default="solicitada", db_index=True)
    mensagem = models.TextField(blank=True, default="")
    resultado = models.JSONField(default=dict, blank=True)
    chave_idempotencia = models.CharField(max_length=120, blank=True, default="", db_index=True)

    class Meta:
        ordering = ["-criado_em"]

    def __str__(self):
        return f"{self.servico}.{self.acao} [{self.estado}] ({self.id})"
