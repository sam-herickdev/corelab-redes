# Generated manually for Django 5.2 compatibility

import uuid

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("painel", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="RegistroAuditoria",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("criado_em", models.DateTimeField(auto_now_add=True, db_index=True)),
                ("usuario_nome", models.CharField(db_index=True, max_length=150)),
                ("perfil", models.CharField(blank=True, default="", max_length=32)),
                ("recurso", models.CharField(db_index=True, max_length=80)),
                ("acao", models.CharField(db_index=True, max_length=80)),
                ("resultado", models.CharField(db_index=True, max_length=32)),
                ("correlacao", models.CharField(blank=True, db_index=True, default="", max_length=64)),
                ("ip_origem", models.CharField(blank=True, default="", max_length=64)),
                ("detalhes", models.JSONField(blank=True, default=dict)),
                (
                    "usuario",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="registros_auditoria",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "ordering": ["-criado_em", "-id"],
            },
        ),
        migrations.CreateModel(
            name="TarefaOperacional",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("criado_em", models.DateTimeField(auto_now_add=True, db_index=True)),
                ("iniciado_em", models.DateTimeField(blank=True, null=True)),
                ("finalizado_em", models.DateTimeField(blank=True, null=True)),
                ("usuario_nome", models.CharField(max_length=150)),
                ("perfil", models.CharField(blank=True, default="", max_length=32)),
                ("servidor", models.CharField(default="debian", max_length=80)),
                ("servico", models.CharField(db_index=True, max_length=64)),
                ("acao", models.CharField(max_length=64)),
                ("parametros", models.JSONField(blank=True, default=dict)),
                (
                    "estado",
                    models.CharField(
                        choices=[
                            ("solicitada", "Solicitada"),
                            ("em_execucao", "Em execução"),
                            ("concluida", "Concluída"),
                            ("falha", "Falha"),
                            ("resultado_desconhecido", "Resultado desconhecido"),
                        ],
                        db_index=True,
                        default="solicitada",
                        max_length=32,
                    ),
                ),
                ("mensagem", models.TextField(blank=True, default="")),
                ("resultado", models.JSONField(blank=True, default=dict)),
                ("chave_idempotencia", models.CharField(blank=True, db_index=True, default="", max_length=120)),
                (
                    "usuario",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="tarefas",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "ordering": ["-criado_em"],
            },
        ),
    ]
