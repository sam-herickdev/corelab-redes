from django.contrib.auth.models import Group, Permission
from django.core.management.base import BaseCommand

PERFIS = {
    "administrador": ["enviar_arquivo", "enviar_email", "alterar_hostname"],
    "operador": ["enviar_arquivo", "enviar_email"],
    "leitor": [],
}


class Command(BaseCommand):
    help = "Cria (ou atualiza) os perfis administrador, operador e leitor com suas permissões."

    def handle(self, *args, **opcoes):
        for nome, codigos in PERFIS.items():
            grupo, criado = Group.objects.get_or_create(name=nome)
            grupo.permissions.set(
                Permission.objects.filter(content_type__app_label="painel", codename__in=codigos)
            )
            self.stdout.write(
                f"{'criado' if criado else 'atualizado'}: {nome} -> {', '.join(codigos) or 'somente consulta'}"
            )
