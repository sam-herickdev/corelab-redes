from django.contrib import admin

from .models import AlteracaoHostname, ContaAutorizada, InstanciaVDI, RegistroAuditoria, TarefaOperacional


@admin.register(ContaAutorizada)
class ContaAutorizadaAdmin(admin.ModelAdmin):
    list_display = ("usuario", "conta")


@admin.register(AlteracaoHostname)
class AlteracaoHostnameAdmin(admin.ModelAdmin):
    list_display = ("original", "alterado_para", "usuario", "criado_em", "restaurado_em")
    readonly_fields = ("usuario", "original", "alterado_para", "criado_em", "restaurado_em")


@admin.register(RegistroAuditoria)
class RegistroAuditoriaAdmin(admin.ModelAdmin):
    list_display = ("criado_em", "usuario_nome", "perfil", "recurso", "acao", "resultado", "correlacao")
    list_filter = ("resultado", "perfil", "recurso")
    search_fields = ("usuario_nome", "recurso", "acao", "correlacao", "ip_origem")
    readonly_fields = (
        "criado_em",
        "usuario",
        "usuario_nome",
        "perfil",
        "recurso",
        "acao",
        "resultado",
        "correlacao",
        "ip_origem",
        "detalhes",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(TarefaOperacional)
class TarefaOperacionalAdmin(admin.ModelAdmin):
    list_display = ("id", "criado_em", "usuario_nome", "servidor", "servico", "acao", "estado")
    list_filter = ("estado", "servidor", "servico")
    search_fields = ("id", "usuario_nome", "servico", "acao", "chave_idempotencia")
    readonly_fields = (
        "id",
        "criado_em",
        "iniciado_em",
        "finalizado_em",
        "usuario",
        "usuario_nome",
        "perfil",
        "servidor",
        "servico",
        "acao",
        "parametros",
        "estado",
        "mensagem",
        "resultado",
        "chave_idempotencia",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(InstanciaVDI)
class InstanciaVDIAdmin(admin.ModelAdmin):
    list_display = ("nome_vm", "proprietario_nome", "imagem_base", "perfil_nome", "cpus", "ram_mb", "estado", "ip_acesso")
    list_filter = ("estado", "perfil_nome", "imagem_base")
    search_fields = ("nome_vm", "proprietario_nome", "ip_acesso")
    readonly_fields = (
        "id",
        "nome_vm",
        "proprietario",
        "proprietario_nome",
        "imagem_base",
        "perfil_nome",
        "cpus",
        "ram_mb",
        "estado",
        "ip_acesso",
        "porta_acesso",
        "protocolo_acesso",
        "erro_ultimo",
        "chave_idempotencia",
        "criado_em",
        "atualizado_em",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
