"""WSGI do Console N2. O coletor de métricas inicia junto com o servidor web."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "console.settings")
application = get_wsgi_application()

from painel import executor  # noqa: E402  (precisa do Django já configurado)
from painel.integracao import metricas  # noqa: E402  (precisa do Django já configurado)

metricas.iniciar_coletor()
executor.iniciar_executor()
