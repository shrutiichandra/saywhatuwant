# Deployment Plan — SayWhatUWant

## Recommended: Fly.io (best fit)

Fly.io is the best option for this stack:
- Runs a Docker container close to your users (global edge)
- Managed Postgres (or attach your own)
- Free tier covers a small personal app
- Single `fly deploy` to ship

---

## Option Comparison

| Option | Cost | Effort | Notes |
|--------|------|--------|-------|
| **Fly.io** | Free tier / ~$5/mo | Low | Best fit — Rust + Postgres first-class |
| Railway | Free tier / ~$5/mo | Low | Similar to Fly, good DX |
| DigitalOcean Droplet | ~$6/mo | Medium | Full control, manual setup |
| AWS EC2 + RDS | $15-30/mo | High | Overkill for personal app |
| VPS (Hetzner/Vultr) | ~$4/mo | Medium | Cheapest, most work |

---

## Step-by-Step: Deploy to Fly.io

### 1. Install flyctl

```bash
curl -L https://fly.io/install.sh | sh
fly auth signup   # or: fly auth login
```

### 2. Add Dockerfile

Create `Dockerfile` in project root:

```dockerfile
FROM rust:1.95-alpine AS builder
RUN apk add --no-cache musl-dev pkgconfig openssl-dev
WORKDIR /app
COPY . .
RUN cargo build --release

FROM alpine:3.19
RUN apk add --no-cache ca-certificates openssl
WORKDIR /app
COPY --from=builder /app/target/release/saywhatuwant ./
COPY --from=builder /app/templates ./templates
COPY --from=builder /app/static ./static
COPY --from=builder /app/migrations ./migrations
EXPOSE 3000
CMD ["./saywhatuwant"]
```

### 3. Launch app on Fly

```bash
cd /path/to/saywhatuwant
fly launch --no-deploy --name saywhatuwant
```

This creates `fly.toml`. Edit the generated `fly.toml`:

```toml
[http_service]
  internal_port = 3000
  force_https = true

[[vm]]
  size = "shared-cpu-1x"
  memory = "256mb"
```

### 4. Create Postgres database

```bash
fly postgres create --name saywhatuwant-db --region ord --vm-size shared-cpu-1x
fly postgres attach saywhatuwant-db
```

This auto-sets `DATABASE_URL` as a secret.

To inspect the database from your machine (for example with TablePlus), open a tunnel and connect
to `localhost:5432`. The credentials are in the `DATABASE_URL` secret
(`fly ssh console -a saywhatuwant -C "printenv DATABASE_URL"`).

```bash
fly proxy 5432:5432 -a saywhatuwant-db
```

### 5. Set environment secrets

```bash
fly secrets set -a saywhatuwant \
  JWT_SECRET="$(openssl rand -hex 32)" \
  BASE_URL="https://saywhatuwant.fly.dev" \
  SMTP_HOST="smtp-relay.brevo.com" \
  SMTP_PORT="587" \
  SMTP_USER="<your SMTP login>" \
  SMTP_PASS="<your SMTP key>" \
  SMTP_FROM="<a sender address verified with your provider>"
```

- Registration requires email verification, so SMTP must work in production.
- `BASE_URL` is used to build the links in emails; it must be the public https URL.
- Journal entries are encrypted in the browser, so the server holds no encryption key.
- Never put real secret values in this file. Check what is set with `fly secrets list`.

### 6. Deploy

```bash
fly deploy
```

App will be live at `https://saywhatuwant.fly.dev`

---

## Pre-deploy Checklist

- [ ] `JWT_SECRET` is a strong random secret (32+ characters)
- [ ] SMTP credentials are set and a verification email arrives
- [ ] `BASE_URL` is set to the production https URL
- [ ] `fly.toml` has `force_https = true`
- [ ] Test register → verify email → set up encryption → write → /me → delete locally before deploying

---

## Gmail App Password Setup (for SMTP)

1. Go to https://myaccount.google.com/security
2. Enable 2-Step Verification
3. Search "App passwords" → generate one for "Mail"
4. Use that 16-char password as `SMTP_PASS`

---

## Production Notes

- **Backups**: Fly Postgres has daily snapshots. Run `fly postgres backup list` to verify.
- **Logs**: `fly logs` streams live server output.
- **SSH into container**: `fly ssh console`
- **Scale up**: `fly scale vm shared-cpu-2x` if needed.
- **Custom domain**: `fly certs add yourdomain.com` then set DNS.

---

## Updating the App

```bash
# make code changes, then:
fly deploy
```

Zero-downtime rolling deploy by default.
