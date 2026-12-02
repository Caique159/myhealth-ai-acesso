// Página de acesso do MyHealth AI: login + MFA (TOTP) + consentimento OAuth do Claude.
// Segurança: ver docs/conhecimento/decisoes/ADR-009-pagina-de-acesso.md
// - Só contém dados PÚBLICOS (URL do projeto e chave pública). Nenhum dado de saúde passa por aqui.
// - Sessão em sessionStorage (some ao fechar a aba).
// - Autorizar um cliente OAuth EXIGE verificação em duas etapas (aal2).
"use strict";

// Impede que a página seja carregada dentro de outro site (clickjacking).
if (window.top !== window.self) {
  document.body.textContent = "Por segurança, esta página não pode ser aberta dentro de outro site.";
  throw new Error("frame bloqueado");
}

const SUPABASE_URL = "https://jljiyxqwmflkizaytpyl.supabase.co";
// Chave PÚBLICA (anon/publishable) — feita para ficar em apps/páginas; o acesso real é controlado por RLS.
const SUPABASE_CHAVE_PUBLICA =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Impsaml5eHF3bWZsa2l6YXl0cHlsIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTYyMjMyMzQsImV4cCI6MjExMTc5OTIzNH0.vHk4vztr2ABH6BRkrLl8LXuUWXIwEFjnsrhqMZZG-XU"; // verificar_segredos: ignorar (chave pública anon)
const NOMES_CLIENTES_ESPERADOS = ["Claude"];

// TEMPORÁRIO — decisão do PO em 2026-12-02 (L-011): MFA dispensado para os testes iniciais, enquanto NÃO há
// dados reais de saúde. Volta a ser OBRIGATÓRIO automaticamente a partir desta data (horário de Brasília).
// O teste PAG-09 reprova se esta data for adiada para mais de 14 dias à frente.
const MFA_DISPENSADO_ATE = "2026-12-16";
const mfaObrigatorio = () => new Date() >= new Date(`${MFA_DISPENSADO_ATE}T00:00:00-03:00`);

const sb = window.supabase.createClient(SUPABASE_URL, SUPABASE_CHAVE_PUBLICA, {
  auth: { storage: window.sessionStorage, persistSession: true, autoRefreshToken: true, detectSessionInUrl: false },
});

const $ = (id) => document.getElementById(id);
const TELAS = ["tela-carregando", "tela-login", "tela-mfa-cadastro", "tela-mfa", "tela-consentimento", "tela-conta"];
const parametros = new URLSearchParams(window.location.search);
const autorizacaoId = parametros.get("authorization_id");
let fatorPendente = null;

function mostrar(tela) {
  for (const t of TELAS) $(t).hidden = t !== tela;
}
function mensagem(texto) {
  $("mensagem").textContent = texto || "";
  $("mensagem").hidden = !texto;
}
function ocupado(form, sim) {
  for (const b of form.querySelectorAll("button")) b.disabled = sim;
}
// Mensagens genéricas: nunca revelar se um e-mail existe ou detalhes internos.
function erroAmigavel(e) {
  const m = String(e?.message || e || "");
  if (/invalid login credentials/i.test(m)) return "E-mail ou senha incorretos.";
  if (/invalid totp|invalid code|expired/i.test(m)) return "Código inválido ou expirado. Tente o próximo código.";
  if (/rate limit|too many/i.test(m)) return "Muitas tentativas. Aguarde alguns minutos.";
  if (/email not confirmed/i.test(m)) return "Conta ainda não confirmada no Supabase (marque Auto Confirm User).";
  return `Não foi possível concluir. Tente novamente. ${codigoTecnico(e)}`;
}
// Código curto para diagnóstico (ex.: invalid_credentials, TypeError). Nunca inclui a mensagem completa,
// e-mail, token ou dado do usuário: só [a-zA-Z0-9_] e no máximo 40 caracteres (PAG-11).
function codigoTecnico(e) {
  const bruto = String(e?.code || e?.name || "desconhecido");
  const status = Number.isInteger(e?.status) ? ` ${e.status}` : "";
  return `(código: ${bruto.replace(/[^A-Za-z0-9_]/g, "").slice(0, 40) || "desconhecido"}${status})`;
}
function redirecionarSeguro(url) {
  const destino = new URL(url);
  if (destino.protocol !== "https:") throw new Error("redirecionamento inseguro bloqueado");
  window.location.replace(destino.href);
}

async function fluxo() {
  mensagem("");
  const { data: { session } } = await sb.auth.getSession();
  if (!session) return mostrar("tela-login");

  const { data: nivel, error: erroNivel } = await sb.auth.mfa.getAuthenticatorAssuranceLevel();
  if (erroNivel) throw erroNivel;

  if (mfaObrigatorio() && nivel.currentLevel !== "aal2") {
    const { data: fatores, error } = await sb.auth.mfa.listFactors();
    if (error) throw error;
    const verificado = fatores.totp.find((f) => f.status === "verified");
    if (verificado) {
      fatorPendente = verificado.id;
      return mostrar("tela-mfa");
    }
    return iniciarCadastroMfa();
  }

  if (autorizacaoId) return mostrarConsentimento();
  return mostrarConta(nivel.currentLevel === "aal2");
}

async function iniciarCadastroMfa() {
  // Remove cadastros de MFA não concluídos para não acumular fatores pendentes.
  const { data: fatores } = await sb.auth.mfa.listFactors();
  for (const f of fatores?.all ?? []) {
    if (f.status !== "verified") await sb.auth.mfa.unenroll({ factorId: f.id });
  }
  const { data, error } = await sb.auth.mfa.enroll({ factorType: "totp", friendlyName: "MyHealth AI" });
  if (error) throw error;
  fatorPendente = data.id;
  $("mfa-qr").src = data.totp.qr_code;
  $("mfa-segredo").textContent = data.totp.secret;
  mostrar("tela-mfa-cadastro");
}

async function verificarCodigo(codigo) {
  const { error } = await sb.auth.mfa.challengeAndVerify({ factorId: fatorPendente, code: codigo });
  if (error) throw error;
  await fluxo();
}

async function mostrarConsentimento() {
  const { data, error } = await sb.auth.oauth.getAuthorizationDetails(autorizacaoId);
  if (error) throw error;
  if (data.redirect_url && !data.authorization_id) return redirecionarSeguro(data.redirect_url);
  const nome = data.client?.name || "Aplicativo desconhecido";
  $("cliente-nome").textContent = nome;
  $("aviso-cliente").hidden = NOMES_CLIENTES_ESPERADOS.includes(nome);
  mostrar("tela-consentimento");
}

async function decidir(aprovar) {
  // Revalida o nível de segurança imediatamente antes de autorizar.
  const { data: nivel } = await sb.auth.mfa.getAuthenticatorAssuranceLevel();
  if (aprovar && mfaObrigatorio() && nivel?.currentLevel !== "aal2") throw new Error("MFA obrigatório para autorizar");
  const r = aprovar
    ? await sb.auth.oauth.approveAuthorization(autorizacaoId)
    : await sb.auth.oauth.denyAuthorization(autorizacaoId);
  if (r.error) throw r.error;
  redirecionarSeguro(r.data.redirect_url);
}

async function mostrarConta(comMfa) {
  // Estado REAL da sessão (nunca texto fixo): só diz "duas etapas" se a sessão for aal2.
  $("estado-mfa").className = comMfa ? "ok" : "alerta";
  $("estado-mfa").textContent = comMfa
    ? "✓ Conectado com verificação em duas etapas."
    : "Conectado só com e-mail e senha (sem verificação em duas etapas).";
  const lista = $("lista-acessos");
  lista.textContent = "";
  const { data, error } = await sb.auth.oauth.listGrants();
  const concessoes = error ? [] : (data ?? []);
  if (!concessoes.length) {
    const li = document.createElement("li");
    li.textContent = "Nenhum aplicativo autorizado.";
    lista.append(li);
  }
  for (const c of concessoes) {
    const li = document.createElement("li");
    li.textContent = c.client?.name || c.client_id || "Aplicativo";
    const b = document.createElement("button");
    b.type = "button";
    b.className = "secundario";
    b.textContent = "Revogar";
    b.addEventListener("click", async () => {
      if (!confirm(`Revogar o acesso de ${li.firstChild.textContent}?`)) return;
      const { error: e } = await sb.auth.oauth.revokeGrant({ clientId: c.client?.id || c.client_id });
      if (e) return mensagem(erroAmigavel(e));
      await fluxo();
    });
    li.append(" ", b);
    lista.append(li);
  }
  if (!mfaObrigatorio()) {
    const [a, m, d] = MFA_DISPENSADO_ATE.split("-");
    mensagem(`Atenção: verificação em duas etapas desativada temporariamente (volta a ser obrigatória em ${d}/${m}/${a}).`);
  }
  mostrar("tela-conta");
}

function aoEnviar(idForm, acao) {
  $(idForm).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    ocupado(ev.target, true);
    mensagem("");
    try {
      await acao();
    } catch (e) {
      mensagem(erroAmigavel(e));
    } finally {
      ocupado(ev.target, false);
    }
  });
}

aoEnviar("form-login", async () => {
  const { error } = await sb.auth.signInWithPassword({ email: $("email").value.trim(), password: $("senha").value });
  $("senha").value = "";
  if (error) throw error;
  await fluxo();
});
aoEnviar("form-mfa-cadastro", () => verificarCodigo($("mfa-codigo-cadastro").value.trim()));
aoEnviar("form-mfa", () => verificarCodigo($("mfa-codigo").value.trim()));

$("btn-autorizar").addEventListener("click", () => decidir(true).catch((e) => mensagem(erroAmigavel(e))));
$("btn-recusar").addEventListener("click", () => decidir(false).catch((e) => mensagem(erroAmigavel(e))));
$("btn-sair").addEventListener("click", async () => {
  await sb.auth.signOut();
  window.location.replace(window.location.pathname);
});

fluxo().catch((e) => {
  mostrar("tela-login");
  mensagem(erroAmigavel(e));
});
