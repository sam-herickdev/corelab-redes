"use strict";
/* Utilitários do Console N2: DOM seguro, chamadas à API, avisos e formatação. */
const CSRF = document.querySelector('meta[name="csrf-token"]').content;

/* h("div", {class: "x"}, "texto", outroNo): cria elementos SEM innerHTML (evita XSS) */
function h(tag, props = {}, ...filhos) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) n.setAttribute(k, v === true ? "" : v);
  }
  for (const f of filhos.flat()) {
    if (f != null && f !== false) n.append(f.nodeType ? f : document.createTextNode(String(f)));
  }
  return n;
}

class ErroApi extends Error {
  constructor(mensagem, status, dados) {
    super(mensagem);
    this.status = status;
    this.dados = dados;
  }
}

/* ---- avisos e faixa de comunicação ---- */
function notificar(tipo, texto, ms) {
  const rotulo = {ok: "✔ Sucesso", erro: "✖ Falha", aviso: "⚠ Atenção", info: "◌ Informação"}[tipo];
  const t = h("div", {class: "toast " + tipo, role: tipo === "erro" ? "alert" : "status"},
    h("strong", {}, rotulo), h("span", {}, texto));
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), ms || (tipo === "erro" ? 10000 : 5000));
}
function faixa(texto, tipo) {
  const f = document.getElementById("faixa");
  f.hidden = !texto;
  f.className = "faixa " + (tipo || "");
  f.textContent = texto || "";
}
let semComunicacao = false;
function perdaComunicacao() {
  if (semComunicacao) return;
  semComunicacao = true;
  faixa("Sem comunicação com o console desde " + new Date().toLocaleTimeString("pt-BR") +
        ". Os dados exibidos podem estar desatualizados.", "erro");
  notificar("erro", "Perda de comunicação com o servidor.");
}
function comunicacaoOk() {
  if (!semComunicacao) return;
  semComunicacao = false;
  faixa("");
  notificar("ok", "Comunicação restabelecida.");
}
let redirecionandoSessao = false;
function sessaoExpirada() {
  if (redirecionandoSessao) return;
  redirecionandoSessao = true;
  faixa("Sua sessão expirou. Redirecionando para o login…", "aviso");
  location.href = "/login/?expirada=1";
}

/* ---- chamadas à API (timeout, CSRF, tratamento de 401/403/erros) ---- */
async function api(url, opcoes = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), opcoes.timeout || 20000);
  const headers = {"X-CSRFToken": CSRF, "Accept": "application/json"};
  if (opcoes.polling) headers["X-Console-Polling"] = "1";
  if (opcoes.contentType) headers["Content-Type"] = opcoes.contentType;
  try {
    const r = await fetch(url, {
      method: opcoes.metodo || "GET", body: opcoes.corpo, credentials: "same-origin",
      headers, signal: ctl.signal});
    let dados = null;
    try { dados = await r.json(); } catch (_) { /* resposta sem JSON */ }
    comunicacaoOk();
    if (r.status === 401) {
      sessaoExpirada();
      throw new ErroApi("Sessão expirada.", 401, dados);
    }
    if (!r.ok) throw new ErroApi((dados && dados.mensagem) || "Falha (HTTP " + r.status + ").", r.status,
        dados);
    return dados;
  } catch (e) {
    if (e instanceof ErroApi) throw e;
    perdaComunicacao();
    throw new ErroApi("Sem comunicação com o console (rede ou servidor indisponível).", 0);
  } finally {
    clearTimeout(timer);
  }
}
const post = (url, campos) => api(url, {metodo: "POST", corpo: new URLSearchParams(campos)});
const postJson = (url, dados) => api(url, {
  metodo: "POST", corpo: JSON.stringify(dados), contentType: "application/json"
});

/* ---- formatação ---- */
function fmtBytes(n) {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}
function fmtDur(s) {
  const d = Math.floor(s / 86400), hh = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return d ? `${d} d ${hh} h` : hh ? `${hh} h ${m} min` : `${m} min`;
}
const paraData = (t) => new Date(typeof t === "number" ? t * 1000 : t);
const fmtHora = (t) => t ? paraData(t).toLocaleTimeString("pt-BR") : "—";
const fmtData = (t) => t ? paraData(t).toLocaleString("pt-BR") : "—";
const idade = (s) => s < 60 ? Math.round(s) + " s" : Math.round(s / 60) + " min";

/* ---- componentes ---- */
const SELOS = {
  ativo: ["●", "Ativo", "ok"], inativo: ["○", "Inativo", "neutro"], falha: ["✖", "Falha", "erro"],
  desconhecido: ["?", "Desconhecido", "aviso"], em_andamento: ["↻", "Em andamento", "info"],
  concluida: ["✔", "Concluída", "ok"]};
function selo(estado) {
  const [simbolo, texto, cor] = SELOS[estado] || SELOS.desconhecido;
  return h("span", {class: "selo " + cor}, simbolo + " " + texto);
}
function renderOperacoes(alvo, ops) {
  alvo.replaceChildren();
  if (!ops.length) { alvo.append(h("li", {class: "vazio"}, "Nenhuma operação nesta sessão.")); return; }
  for (const o of ops) {
    alvo.append(h("li", {class: "op"},
      h("div", {}, h("strong", {}, o.tipo), " ", o.descricao, h("br"), h("small", {}, o.detalhe || "")),
      o.estado === "em_andamento" && o.progresso != null
        ? h("progress", {max: 100, value: o.progresso, "aria-label": "progresso"}) : null,
      h("div", {class: "op-dir"}, selo(o.estado), h("br"), h("small", {}, fmtHora(o.inicio)))));
  }
}
function sondar(fn, ms) {
  const ciclo = async (primeiro) => {
    if (!document.hidden) { try { await fn(!primeiro); } catch (_) { /* já notificado por api() */ } }
    setTimeout(() => ciclo(false), ms);
  };
  ciclo(true);
}
function mostrarErroCampo(id, texto) { document.getElementById(id).textContent = texto || ""; }

/* ---- alternância de tema claro/escuro ---- */
(function iniciarTema() {
  const btn = document.getElementById("btn-tema");
  if (!btn) return;
  const atualizarRotulo = () => {
    const escuro = document.documentElement.dataset.tema === "escuro";
    btn.setAttribute("aria-pressed", escuro ? "true" : "false");
    btn.title = escuro ? "Mudar para tema claro" : "Mudar para tema escuro";
    btn.setAttribute("aria-label", btn.title);
  };
  atualizarRotulo();
  btn.addEventListener("click", () => {
    const proximoEscuro = document.documentElement.dataset.tema !== "escuro";
    if (proximoEscuro) {
      document.documentElement.dataset.tema = "escuro";
      try { localStorage.setItem("console_tema", "escuro"); } catch (_) {}
    } else {
      delete document.documentElement.dataset.tema;
      try { localStorage.setItem("console_tema", "claro"); } catch (_) {}
    }
    btn.classList.remove("girando");
    void btn.offsetWidth;
    btn.classList.add("girando");

    const alvo = document.getElementById("conteudo");
    if (alvo) {
      alvo.classList.remove("tema-onda");
      void alvo.offsetWidth;
      alvo.classList.add("tema-onda");
    }
    atualizarRotulo();
    window.dispatchEvent(new CustomEvent("console:tema-alterado"));
  });
})();

/* ---- menu lateral retrátil ---- */
(function iniciarMenu() {
  const btn = document.getElementById("btn-menu");
  if (!btn) return;
  const atualizarEstado = () => {
    const recolhido = document.documentElement.dataset.menu === "recolhido";
    btn.setAttribute("aria-expanded", recolhido ? "false" : "true");
    btn.title = recolhido ? "Expandir menu" : "Recolher menu";
    btn.setAttribute("aria-label", btn.title);
  };
  atualizarEstado();
  btn.addEventListener("click", () => {
    const proximoRecolhido = document.documentElement.dataset.menu !== "recolhido";
    if (proximoRecolhido) {
      document.documentElement.dataset.menu = "recolhido";
      try { localStorage.setItem("console_menu", "recolhido"); } catch (_) {}
    } else {
      delete document.documentElement.dataset.menu;
      try { localStorage.setItem("console_menu", "expandido"); } catch (_) {}
    }
    atualizarEstado();
  });
})();

/* ---- transição suave entre páginas ao clicar no menu ---- */
(function iniciarTransicaoPaginas() {
  const conteudo = document.getElementById("conteudo");
  if (!conteudo) return;
  for (const link of document.querySelectorAll(".menu a[href]")) {
    link.addEventListener("click", (ev) => {
      if (
        ev.defaultPrevented ||
        ev.button !== 0 ||
        ev.ctrlKey ||
        ev.metaKey ||
        ev.shiftKey ||
        ev.altKey ||
        link.getAttribute("aria-current") === "page"
      ) {
        return;
      }
      ev.preventDefault();
      conteudo.classList.add("saindo");
      const destino = link.href;
      setTimeout(() => { window.location.href = destino; }, 120);
    });
  }
})();

/* ---- transição suave de entrada pós-login e saída no logout ---- */
(function iniciarTransicaoSessao() {
  const app = document.querySelector(".app");
  if (!app) return;
  try {
    if (sessionStorage.getItem("console_transicao") === "entrou") {
      sessionStorage.removeItem("console_transicao");
      app.classList.add("app-entrando");
    }
  } catch (_) {}

  const formSair = document.querySelector('.topo-dir form[action$="/sair/"]');
  let saindo = false;
  if (formSair) {
    formSair.addEventListener("submit", (ev) => {
      if (saindo) {
        ev.preventDefault();
        return;
      }
      saindo = true;
      ev.preventDefault();
      const btnSair = formSair.querySelector("button");
      if (btnSair) {
        btnSair.disabled = true;
        btnSair.textContent = "Saindo…";
      }
      app.classList.add("app-saindo");
      setTimeout(() => { formSair.submit(); }, 240);
    });
  }
})();
