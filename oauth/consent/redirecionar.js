// O Supabase envia o usuário para <site>/oauth/consent?authorization_id=...
// Leva para a página principal mantendo SOMENTE o parâmetro authorization_id.
"use strict";
const id = new URLSearchParams(window.location.search).get("authorization_id") || "";
const destino = new URL("../../", window.location.href);
if (/^[A-Za-z0-9_-]{1,200}$/.test(id)) destino.searchParams.set("authorization_id", id);
window.location.replace(destino.href);
