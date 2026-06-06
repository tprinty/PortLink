import { NextResponse, type NextRequest } from "next/server";
import { createServerClient } from "@supabase/ssr";
import type { Database } from "@/types/database";
import type { CookieOptions } from "@supabase/ssr";

/**
 * GET /auth/confirm
 *
 * Handles PKCE magic-link verification.
 * The custom email template links here with token_hash and type params.
 * Verifies the token hash via the Supabase REST API, then sets the session
 * cookies on the redirect response.
 */
export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url);
  const tokenHash = searchParams.get("token_hash");
  const type = searchParams.get("type") as
    | "magiclink"
    | "email"
    | null;

  const host = request.headers.get("host") || new URL(request.url).host;
  const protocol = request.headers.get("x-forwarded-proto") || "http";
  const baseUrl = `${protocol}://${host}`;

  if (!tokenHash || !type) {
    return NextResponse.redirect(`${baseUrl}/login?error=missing_token`);
  }

  // Call the Supabase verify endpoint directly to avoid PKCE code_verifier issues
  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL!;
  const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!;

  const verifyResponse = await fetch(`${supabaseUrl}/auth/v1/verify`, {
    method: "POST",
    headers: {
      apikey: supabaseAnonKey,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ token_hash: tokenHash, type }),
  });

  if (!verifyResponse.ok) {
    const err = await verifyResponse.json().catch(() => ({}));
    console.error("[auth/confirm] verify failed:", err);
    return NextResponse.redirect(`${baseUrl}/login?error=auth_failed`);
  }

  const session = await verifyResponse.json();

  const redirectUrl = new URL("/dashboard", baseUrl);
  const response = NextResponse.redirect(redirectUrl);

  // Collect cookies that setSession wants to write
  const cookiesToSet: { name: string; value: string; options: CookieOptions }[] = [];

  const supabase = createServerClient<Database>(supabaseUrl, supabaseAnonKey, {
    cookies: {
      getAll() {
        return request.cookies.getAll();
      },
      setAll(cookies) {
        cookiesToSet.push(...cookies);
      },
    },
  });

  const { error } = await supabase.auth.setSession({
    access_token: session.access_token,
    refresh_token: session.refresh_token,
  });

  console.log("[auth/confirm] setSession error:", error);
  console.log("[auth/confirm] cookies to set:", cookiesToSet.length);
  console.log("[auth/confirm] request.url:", request.url);
  console.log("[auth/confirm] redirectUrl:", redirectUrl.toString());

  // Apply collected cookies to the redirect response
  for (const { name, value, options } of cookiesToSet) {
    console.log("[auth/confirm] setting cookie:", name);
    response.cookies.set(name, value, options);
  }

  return response;
}
