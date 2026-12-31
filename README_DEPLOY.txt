OMBUGO V54 BIOMETRIC WORKER DEPLOYMENT

Project: ombugo-biometric-auth
Worker URL: https://ombugo-biometric-auth.alosiwilliam1.workers.dev
KV binding: KV_BINDING
KV namespace ID: 97c7334d5cd14a32bb4c67308733aa08
Allowed website origin: https://ombugo-school-1.vercel.app
WebAuthn RP ID: ombugo-school-1.vercel.app

IMPORTANT
- This is a multi-file Worker project. Do not paste only src/index.js into the Hello World editor unless the npm dependency is also configured.
- Deploy this project with Wrangler / Cloudflare Workers Builds so npm dependency @simplewebauthn/server is installed.
- Keep the existing KV namespace binding. The wrangler.toml in this package already references its ID.
- Add these as Worker secrets (never as plain text vars, GitHub files, or chat messages):
  SUPABASE_URL
  SUPABASE_ANON_KEY
  SUPABASE_SERVICE_ROLE_KEY
- Preserve the exact existing Supabase project URL and keys. Do not share secret values.

CLI deployment from this folder:
  npm install
  npx wrangler secret put SUPABASE_URL
  npx wrangler secret put SUPABASE_ANON_KEY
  npx wrangler secret put SUPABASE_SERVICE_ROLE_KEY
  npx wrangler deploy

After deployment, test the Worker endpoint by opening it in a browser. A GET request should return a small JSON error saying POST required; that confirms the Worker is responding, not that biometric registration has been tested.

Then test from https://ombugo-school-1.vercel.app/ while signed into an approved teacher account:
1. Register this device fingerprint.
2. Complete the phone's platform prompt.
3. Biometric check-in.
4. Biometric check-out.
5. Confirm the administrator attendance view shows the server timestamps.

Biometric verification requires HTTPS and internet access. The phone OS performs fingerprint/face verification; the server stores a WebAuthn public key, not a fingerprint image.
