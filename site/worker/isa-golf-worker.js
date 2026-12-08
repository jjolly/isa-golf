// isa-golf-worker — routes https://selfserving.systems/isa-golf* to the
// cluster-served app behind https://jjolly.dev/isa-golf (edge SWAG ->
// megabox k3s NodePort 30115), keeping selfserving.systems as the
// canonical browser-facing URL.
//
// Deploy (one of):
//   - paste into the Cloudflare dashboard: Workers & Pages -> Create Worker
//     (name: isa-golf), then add a route on the selfserving.systems zone:
//     pattern "selfserving.systems/isa-golf*" -> isa-golf
//   - or with wrangler + an API token that has Workers scope:
//       npx wrangler deploy site/worker/isa-golf-worker.js \
//         --name isa-golf --route "selfserving.systems/isa-golf*"
//
// Register BOTH OAuth redirect URIs on the existing Google OAuth client
// (the quizmaster one):
//   https://jjolly.dev/isa-golf/oauth/callback
//   https://selfserving.systems/isa-golf/oauth/callback
// The app reads X-Original-Host (set below, forwarded by SWAG) to pick the
// right one, so sign-in works from either hostname.

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const upstream = new URL(request.url);
    upstream.hostname = "jjolly.dev";
    upstream.protocol = "https:";

    const headers = new Headers(request.headers);
    headers.set("X-Original-Host", url.hostname);
    // keep Host aligned with the actual upstream so SWAG's default vhost
    // matches; the original host rides in X-Original-Host
    headers.set("Host", "jjolly.dev");
    // never let the browser's cookies get scoped wrong: path stays as-is,
    // the app sets its cookie on Path=/isa-golf which is identical on both
    // hostnames.

    const init = {
      method: request.method,
      headers: headers,
      redirect: "manual", // preserve 3xx bodies (OAuth flow) to the browser
    };
    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = await request.arrayBuffer();
      init.duplex = "half";
    }

    const resp = await fetch(upstream.toString(), init);

    // rewrite absolute Location headers that point at the upstream host
    const outHeaders = new Headers(resp.headers);
    const loc = outHeaders.get("Location");
    if (loc && loc.startsWith("https://jjolly.dev/isa-golf")) {
      outHeaders.set(
        "Location",
        loc.replace("https://jjolly.dev/isa-golf", "https://selfserving.systems/isa-golf")
      );
    }
    // The app's OIDC flow issues redirects to accounts.google.com with a
    // redirect_uri built from X-Original-Host — those pass through untouched.
    return new Response(resp.body, {
      status: resp.status,
      statusText: resp.statusText,
      headers: outHeaders,
    });
  },
};
