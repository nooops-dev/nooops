# Deploying NoOops to Cloudflare

NoOops deploys as a **single Cloudflare Worker with Static Assets** (`ui/dist` + Hono API/Proxy) backed by **Cloudflare D1**. The vault dashboard and proxy run on one dedicated app origin (`https://app.nooops.dev`, while the public documentation and marketing site live at `https://nooops.dev`), avoiding cross-origin credential issues.

## 1. Prerequisites
- A Cloudflare account managing your domain (for example `app.nooops.dev` under zone `nooops.dev`)
- Node.js 22+ installed locally
- Logged into Wrangler:
  ```bash
  npx wrangler login
  ```

## 2. Create the D1 Database & Run Migrations
1. Create the database:
   ```bash
   npx wrangler d1 create nooops-vault
   ```
2. Copy the `database_id` from the output into `worker/wrangler.toml` (replacing `REPLACE_WITH_D1_DATABASE_ID`), and set `APP_ORIGIN` to your vault origin (`https://app.nooops.dev`).
3. **Ensure D1 Read Replication stays OFF** (single-primary strong consistency is required for atomic single-use TOTP, approval consumption, and instant device revocation).
4. Apply the schema:
   ```bash
   npx wrangler d1 migrations apply nooops-vault --remote --config worker/wrangler.toml
   ```

## 3. Set Your Vault Master Key (`KEK_B64`)
Generate a random 32-byte (256-bit) base64 key and store it as a Cloudflare Worker Secret (keep a disaster-recovery copy in an offline or encrypted secret vault):
```bash
openssl rand -base64 32 | npx wrangler secret put KEK_B64 --config worker/wrangler.toml
```

## 3a. Phone approval keys (optional, one time)

Phone notifications need a VAPID key pair. Generate it once and keep the private half out of the repository:

```bash
node -e "crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign']).then(async k=>{const b=x=>Buffer.from(x).toString('base64url');console.log('VAPID_PUBLIC_KEY='+b(await crypto.subtle.exportKey('raw',k.publicKey)));console.log('VAPID_PRIVATE_KEY='+(await crypto.subtle.exportKey('jwk',k.privateKey)).d)})"
```

- `VAPID_PUBLIC_KEY`: add under `[vars]` in `worker/wrangler.toml` (it is public).
- `VAPID_PRIVATE_KEY`: `npx wrangler secret put VAPID_PRIVATE_KEY --config worker/wrangler.toml`.

Changing the pair later disconnects every enrolled phone; each must be set up again. Without these two values phone approval stays off and dashboard approval keeps working.

## 4. Build & Deploy

Use a clean checkout and Node 22.18 or later. Run `npm run build:deploy` to check
the UI and signed downloads locally. This preserves the last signed CLI and daemon
even when the source version is ahead. If you built a local CLI in ui/public,
switch to a clean checkout first. Never regenerate checksums to bypass a failure.

The command below also uploads the Worker. Use it only for an approved deployment.
```bash
npm ci
npm run deploy
```

## 5. Attach Custom Domain & Required Edge WAF / Rate Limiting
1. In **Cloudflare Dashboard → Workers & Pages → nooops → Settings → Domains & Routes**, attach your vault custom domain (`app.nooops.dev`).
2. **Required for internet-facing deployments:** Configure **Cloudflare WAF Rate Limiting rules** (`Security → WAF → Rate limiting rules`) in front of authentication, pairing, and approval endpoints so volumetric brute-force traffic is dropped at the edge before consuming Worker or D1 quotas (in addition to NoOops's built-in D1 per-IP/account rate limits):
   - `/api/auth/*` (login, registration, password reset): e.g. max 10 requests / 10 seconds per IP.
   - `/api/device/start`, `/api/device/poll`, `/api/ssh/knock/*`, `/api/ssh/host/enroll/*`: e.g. max 20 requests / 10 seconds per IP.
   - `/api/approver/*`: e.g. max 30 requests / 10 seconds per IP.
3. *(Optional)* Put **Cloudflare Access** in front of `/api/auth/*` and `/` on single-team deployments while leaving `/s/*`, `/d/*`, `/api/device/*`, and `/api/ssh/*` reachable for paired workstations and SSH hosts.

## 6. First-Run Setup
Open `https://app.nooops.dev` (or your custom `APP_ORIGIN`) in a browser, create your admin account + password, scan the TOTP QR code in your authenticator app, store the 8 single-use recovery codes in an offline or encrypted secret vault, and enter your first 6-digit code to unlock.

## 7. Security contact (`security.txt`) renewal
`https://app.nooops.dev/.well-known/security.txt` (and `https://nooops.dev/.well-known/security.txt` on the public site) is served by the Worker (`worker/src/index.ts`, `SECURITY_TXT_EXPIRES`). RFC 9116 treats an expired file as invalid, so renew it before it lapses: move `SECURITY_TXT_EXPIRES` forward (keep it under a year ahead), re-sign with the NoOops Security OpenPGP key, commit, and deploy. `worker/src/security-txt.test.ts` starts failing 30 days before expiry as the reminder. The current value expires **2027-06-30**.
