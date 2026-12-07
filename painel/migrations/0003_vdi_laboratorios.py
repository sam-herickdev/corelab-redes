# Generated manually for Django 5.2 compatibility

import uuid

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("painel", "0002_auditoria_e_tarefas"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="InstanciaVDI",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("nome_vm", models.CharField(max_length=80, unique=True)),
                ("proprietario_nome", models.CharField(db_index=True, max_length=150)),
                ("imagem_base", models.CharField(max_length=80)),
                ("perfil_nome", models.CharField(max_length=40)),
                ("cpus", models.PositiveSmallIntegerField()),
                ("ram_mb", models.PositiveIntegerField()),
                (
                    "estado",
                    models.CharField(
                        choices=[
                            ("solicitada", "Solicitada"),
                            ("em_criacao", "Em criação"),
                            ("iniciando", "Iniciando"),
                            ("disponivel", "Disponível"),
                            ("desligada", "Desligada"),
                            ("falha", "Falha"),
                            ("em_exclusao", "Em exclusão"),
                        ],
                        db_index=True,
                        default="solicitada",
                        max_length=32,
                    ),
                ),
                ("ip_acesso", models.CharField(blank=True, default="", max_length=64)),
                ("porta_acesso", models.PositiveIntegerField(default=3389)),
                ("protocolo_acesso", models.CharField(default="rdp", max_length=16)),
                ("erro_ultimo", models.TextField(blank=True, default="")),
                ("chave_idempotencia", models.CharField(blank=True, db_index=True, default="", max_length=120)),
                ("criado_em", models.DateTimeField(auto_now_add=True, db_index=True)),
                ("atualizado_em", models.DateTimeField(auto_now=True)),
                (
                    "proprietario",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="instancias_vdi",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "ordering": ["-criado_em"],
            },
        ),
    ]
