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
