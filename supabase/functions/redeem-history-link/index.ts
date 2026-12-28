import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": Deno.env.get("SITE_ORIGIN") ?? "",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

async function sha256(value: string) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Método não permitido." }, 405);

  const { token } = await req.json().catch(() => ({}));
  if (typeof token !== "string" || !/^[a-f0-9]{64}$/i.test(token)) {
    return json({ error: "Link inválido ou expirado." }, 401);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !serviceRoleKey) return json({ error: "Configuração do servidor incompleta." }, 500);

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: link, error: linkError } = await supabase
    .from("customer_access_links")
    .select("id, customer_id, expires_at, revoked_at")
    .eq("token_hash", await sha256(token))
    .is("revoked_at", null)
    .gt("expires_at", new Date().toISOString())
    .maybeSingle();

  if (linkError || !link) return json({ error: "Link inválido ou expirado." }, 401);

  const { data: customer, error: customerError } = await supabase
    .from("customers")
    .select("full_name")
    .eq("id", link.customer_id)
    .single();

  if (customerError || !customer) return json({ error: "Cadastro não encontrado." }, 404);

  const { data: orders, error: ordersError } = await supabase
    .from("orders")
    .select("id, status, total, delivery_method, neighborhood, address, notes, created_at, order_items(id, product_name, quantity, unit_price, line_total)")
    .eq("customer_id", link.customer_id)
    .order("created_at", { ascending: false })
    .limit(50);

  if (ordersError) return json({ error: "Não foi possível carregar os pedidos." }, 500);

  return json({
    customer_name: customer.full_name,
    expires_at: link.expires_at,
    orders: orders ?? [],
  });
});
