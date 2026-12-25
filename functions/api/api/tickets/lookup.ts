interface Env {
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  STAFF_PIN: string;
}

interface TicketRow {
  ref: string;
  full_name: string;
  tier: "VIP" | "VVIP";
  qty: number;
  amount_mru: number;
  paid: boolean;
  used_at: string | null;
}

const JSON_HEADERS = { "Content-Type": "application/json; charset=utf-8" };

function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const bufA = enc.encode(a);
  const bufB = enc.encode(b);
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < bufA.length; i++) {
    diff |= bufA[i] ^ bufB[i];
  }
  return diff === 0;
}

export const onRequestPost: PagesFunction<Env> = async (context) => {
  const { request, env } = context;

  const pin = request.headers.get("x-staff-pin") || "";
  if (!env.STAFF_PIN || !timingSafeEqualStr(pin, env.STAFF_PIN)) {
    return new Response(JSON.stringify({ error: "UNAUTHORIZED" }), {
      status: 401,
      headers: JSON_HEADERS,
    });
  }

  let body: { ref?: string };
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: "INVALID_JSON" }), {
      status: 400,
      headers: JSON_HEADERS,
    });
  }

  const ref = String(body.ref || "").trim().toUpperCase();
  if (!/^BTE-\d{4,8}$/.test(ref)) {
    return new Response(JSON.stringify({ error: "INVALID_REF" }), {
      status: 400,
      headers: JSON_HEADERS,
    });
  }

  const url = `${env.SUPABASE_URL}/rest/v1/tickets?ref=eq.${encodeURIComponent(
    ref
  )}&select=ref,full_name,tier,qty,amount_mru,paid,used_at&limit=1`;

  const res = await fetch(url, {
    headers: {
      apikey: env.SUPABASE_SERVICE_ROLE_KEY,
      Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    },
  });

  if (!res.ok) {
    return new Response(JSON.stringify({ error: "SERVER_ERROR" }), {
      status: 500,
      headers: JSON_HEADERS,
    });
  }

  const rows = (await res.json()) as TicketRow[];
  if (!rows[0]) {
    return new Response(JSON.stringify({ error: "NOT_FOUND" }), {
      status: 404,
      headers: JSON_HEADERS,
    });
  }

  return new Response(JSON.stringify({ ticket: rows[0] }), {
    status: 200,
    headers: JSON_HEADERS,
  });
};
