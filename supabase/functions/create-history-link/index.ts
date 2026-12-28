import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": Deno.env.get("SITE_ORIGIN") ?? "",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-admin-key",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function normalizeBrazilPhone(value: string) {
  const digits = value.replace(/\D/g, "");
  if (digits.length === 10 || digits.length === 11) return `+55${digits}`;
  if ((digits.length === 12 || digits.length === 13) && digits.startsWith("55")) return `+${digits}`;
  return null;
}

async function sha256(value: string) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Método não permitido." }, 405);

  const adminKey = Deno.env.get("HISTORY_LINK_ADMIN_KEY");
  const providedKey = req.headers.get("x-admin-key") ?? "";
  if (!adminKey || providedKey.length !== adminKey.length) return json({ error: "Não autorizado." }, 401);

  let authorized = false;
  try {
    const a = new TextEncoder().encode(providedKey);
    const b = new TextEncoder().encode(adminKey);
    const digestA = await crypto.subtle.digest("SHA-256", a);
    const digestB = await crypto.subtle.digest("SHA-256", b);
    authorized = new Uint8Array(digestA).every((v, i) => v === new Uint8Array(digestB)[i]);
  } catch {
    authorized = false;
  }
  if (!authorized) return json({ error: "Não autorizado." }, 401);

  const { phone } = await req.json().catch(() => ({}));
  if (typeof phone !== "string") return json({ error: "Informe o telefone do cliente." }, 400);
  const phoneE164 = normalizeBrazilPhone(phone);
  if (!phoneE164) return json({ error: "Telefone inválido. Use DDD e número." }, 400);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const siteUrl = Deno.env.get("SITE_URL");
  if (!supabaseUrl || !serviceRoleKey || !siteUrl) {
    return json({ error: "Configuração do servidor incompleta." }, 500);
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: customer, error: customerError } = await supabase
    .from("customers")
    .select("id, full_name, phone_e164")
    .eq("phone_e164", phoneE164)
    .maybeSingle();

  if (customerError) return json({ error: "Não foi possível localizar o cadastro." }, 500);
  if (!customer) return json({ error: "Não encontramos cadastro com esse telefone." }, 404);

  const token = randomToken();
  const tokenHash = await sha256(token);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  const { error: insertError } = await supabase.from("customer_access_links").insert({
    customer_id: customer.id,
    token_hash: tokenHash,
    expires_at: expiresAt,
  });
  if (insertError) return json({ error: "Não foi possível gerar o link." }, 500);

  const baseUrl = siteUrl.replace(/\/$/, "");
  return json({
    customer_name: customer.full_name,
    expires_at: expiresAt,
    access_url: `${baseUrl}/?historico=${token}`,
  });
});
