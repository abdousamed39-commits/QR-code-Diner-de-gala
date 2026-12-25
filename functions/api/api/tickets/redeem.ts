interface Env {
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  HMAC_SECRET: string;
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

async function computeHmacHex(payload: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export const onRequestPost: PagesFunction<Env> = async (context) => {
  const { request, env } = context;

  const pin = request.headers.get("x-staff-pin") || "";
  if (!env.STAFF_PIN || !timingSafeEqualStr(pin, env.STAFF_PIN)) {
    return new Response(
      JSON.stringify({ allowed: false, color: "RED", reason: "UNAUTHORIZED" }),
      { status: 401, headers: JSON_HEADERS }
    );
  }

  let body: { ref?: string; sig?: string };
  try {
    body = await request.json();
  } catch {
    return new Response(
      JSON.stringify({ allowed: false, color: "RED", reason: "INVALID_JSON" }),
      { status: 400, headers: JSON_HEADERS }
    );
  }

  const ref = String(body.ref || "").trim().toUpperCase();
  const sig = String(body.sig || "").trim().toLowerCase();

  if (!ref || !sig) {
    return new Response(
      JSON.stringify({ allowed: false, color: "RED", reason: "MISSING_PARAMS" }),
      { status: 400, headers: JSON_HEADERS }
    );
  }

  const baseHeaders = {
    apikey: env.SUPABASE_SERVICE_ROLE_KEY,
    Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    "Content-Type": "application/json",
  };

  // 1. Lecture du billet
  const readUrl = `${env.SUPABASE_URL}/rest/v1/tickets?ref=eq.${encodeURIComponent(
    ref
  )}&select=ref,full_name,tier,qty,amount_mru,paid,used_at&limit=1`;

  const readRes = await fetch(readUrl, { headers: baseHeaders });
  if (!readRes.ok) {
    return new Response(
      JSON.stringify({ allowed: false, color: "RED", reason: "SERVER_ERROR" }),
      { status: 500, headers: JSON_HEADERS }
    );
  }

  const rows = (await readRes.json()) as TicketRow[];
  const ticket = rows[0];
  if (!ticket) {
    return new Response(
      JSON.stringify({ allowed: false, color: "RED", reason: "NOT_FOUND" }),
      { status: 404, headers: JSON_HEADERS }
    );
  }

  // 2. Vérification HMAC
  const payload = `${ticket.ref}|${ticket.tier}|${ticket.qty}|${ticket.amount_mru}`;
  const expectedSig = await computeHmacHex(payload, env.HMAC_SECRET);
  if (!timingSafeEqualStr(expectedSig, sig)) {
    return new Response(
      JSON.stringify({ allowed: false, color: "RED", reason: "FAKE_OR_TAMPERED_QR" }),
      { status: 403, headers: JSON_HEADERS }
    );
  }

  // 3. Vérification paiement
  if (!ticket.paid) {
    return new Response(
      JSON.stringify({ allowed: false, color: "ORANGE", reason: "UNPAID", ticket }),
      { status: 409, headers: JSON_HEADERS }
    );
  }

  // 4. Consommation atomique anti-doublon
  const nowIso = new Date().toISOString();
  const patchUrl = `${env.SUPABASE_URL}/rest/v1/tickets?ref=eq.${encodeURIComponent(
    ref
  )}&paid=eq.true&used_at=is.null`;

  const patchRes = await fetch(patchUrl, {
    method: "PATCH",
    headers: { ...baseHeaders, Prefer: "return=representation" },
    body: JSON.stringify({ used_at: nowIso }),
  });

  if (!patchRes.ok) {
    return new Response(
      JSON.stringify({ allowed: false, color: "RED", reason: "SERVER_ERROR" }),
      { status: 500, headers: JSON_HEADERS }
    );
  }

  const updated = (await patchRes.json()) as TicketRow[];
  if (updated.length === 0) {
    return new Response(
      JSON.stringify({
        allowed: false,
        color: "RED",
        reason: "ALREADY_USED",
        ticket,
      }),
      { status: 409, headers: JSON_HEADERS }
    );
  }

  return new Response(
    JSON.stringify({
      allowed: true,
      color: "GREEN",
      reason: "VALIDATED",
      ticket: updated[0],
    }),
    { status: 200, headers: JSON_HEADERS }
  );
};
