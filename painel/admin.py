from django.contrib import admin

from .models import AlteracaoHostname, ContaAutorizada


@admin.register(ContaAutorizada)
class ContaAutorizadaAdmin(admin.ModelAdmin):
    list_display = ("usuario", "conta")


@admin.register(AlteracaoHostname)
class AlteracaoHostnameAdmin(admin.ModelAdmin):
    list_display = ("original", "alterado_para", "usuario", "criado_em", "restaurado_em")
    readonly_fields = ("usuario", "original", "alterado_para", "criado_em", "restaurado_em")
