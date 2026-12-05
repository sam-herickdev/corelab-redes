from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),  # cadastro de usuários, perfis e contas de e-mail
    path("", include("painel.urls")),
]
