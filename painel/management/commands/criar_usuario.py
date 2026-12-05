import getpass

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from painel.models import ContaAutorizada
from painel.permissoes import PAPEIS


class Command(BaseCommand):
    help = "Cadastra um usuário do console (perfil e contas de e-mail); a senha é pedida no terminal."

    def add_arguments(self, parser):
        parser.add_argument("usuario")
        parser.add_argument("perfil", choices=PAPEIS)
        parser.add_argument("--contas", default="", help="chaves separadas por vírgula, ex.: aluno,suporte")

    def handle(self, *args, usuario, perfil, contas, **opcoes):
        User = get_user_model()
        if User.objects.filter(username=usuario).exists():
            raise CommandError(f"O usuário {usuario} já existe.")
        senha = getpass.getpass("Senha: ")
        try:
            validate_password(senha)
        except ValidationError as e:
            raise CommandError("; ".join(e.messages))
        u = User.objects.create_user(username=usuario, password=senha)
        u.groups.add(Group.objects.get(name=perfil))
        for conta in [c.strip() for c in contas.split(",") if c.strip()]:
            ContaAutorizada.objects.create(usuario=u, conta=conta)
        self.stdout.write(self.style.SUCCESS(f"Usuário {usuario} criado com o perfil {perfil}."))
