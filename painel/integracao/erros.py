"""Erros da camada de integração: a mensagem pode ser exibida ao usuário."""


class ErroConsole(Exception):
    """Erro previsto. `mensagem` nunca contém credenciais nem detalhes internos."""

    def __init__(self, mensagem, codigo="erro"):
        super().__init__(mensagem)
        self.mensagem = mensagem
        self.codigo = codigo
