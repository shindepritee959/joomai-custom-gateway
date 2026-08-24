# Deploying the miniOrange MCP Broker to another server

This is the guide actually used to stand up the broker on the first server
(`magento.shanekatear.in`), written up so the same steps can be repeated
elsewhere. Replace `YOUR_DOMAIN` throughout with the real public domain for
the new server.

---

## 0. Before you start — survey the target server

Do NOT skip this. The first deployment found a leftover half-configured
Apache vhost and a global Basic-Auth wall that would have silently blocked
ChatGPT/OpenAI from ever reaching the broker. Check for equivalents here:

```bash
# What's already running, so you don't collide with it
docker ps -a
docker compose ls

# What ports are already taken
sudo ss -tulpn

# Which web server fronts this box: Apache or nginx?
httpd -v 2>&1 || nginx -v 2>&1

# For Apache: which vhost currently answers for YOUR_DOMAIN, and does it
# have any existing proxy/auth config already sitting there unused?
sudo apachectl -S 2>&1
grep -rl "YOUR_DOMAIN" /etc/httpd/conf.d/ /etc/httpd/conf/ 2>/dev/null

# For nginx equivalent:
sudo nginx -T 2>&1 | grep -A5 "server_name YOUR_DOMAIN"
```

Confirm the ports the broker wants (`8020` broker, `5434` postgres, `6381`
redis — or pick different free ones) are not already bound by something
else on this host.

---

## 1. Copy the project over

Either `git clone` the repo on the new server, or copy the `saas/` directory
tree as a unit (it must land somewhere with `docker-compose.yml`, `.env`,
and `backend/` all siblings, since compose paths are relative):

```bash
# e.g. via scp/rsync from this machine
rsync -avz --exclude='.git' \
  /var/www/html/miniorange-broker-openai-challenge/ai-governance-policy-enforcement/saas/ \
  user@new-server:/opt/mcp-broker/
```

If the files were copied via a Windows machine / zip download, they may
come with stray `*Zone.Identifier` companion files (Samba/Windows metadata,
not part of the app). Remove them on the new server:

```bash
find /opt/mcp-broker -iname "*Zone.Identifier*" -delete
```

---

## 2. Create `.env`

Copy `.env.example` to `.env` in the same directory as `docker-compose.yml`,
then fill in real values — do not reuse the passwords/key from the first
server; generate fresh ones on the new box:

```bash
cd /opt/mcp-broker   # wherever saas/ landed

PG_PASS=$(openssl rand -base64 24 | tr -d '=+/' | cut -c1-32)
REDIS_PASS=$(openssl rand -base64 24 | tr -d '=+/' | cut -c1-32)
FERNET_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
# ^ needs `cryptography` installed for python3 on the host; if missing:
#   pip3 install cryptography  (or generate it via a one-off container, see step 3 note)

cat > .env <<EOF
APP_ENV=production

# Postgres
POSTGRES_USER=agentguard
POSTGRES_PASSWORD=${PG_PASS}
POSTGRES_HOST_PORT=5434
DATABASE_URL=postgresql+asyncpg://agentguard:${PG_PASS}@postgres:5432/agentguard

# Redis
REDIS_PASSWORD=${REDIS_PASS}
REDIS_HOST_PORT=6381
REDIS_URL=redis://:${REDIS_PASS}@redis:6379/0

# Broker identity — this becomes the OAuth issuer ChatGPT sees
BROKER_BASE_URL=https://YOUR_DOMAIN

# Encryption key for stored WordPress tokens — generate once, NEVER change after data exists
BROKER_TOKEN_ENCRYPTION_KEY=${FERNET_KEY}

# OpenAI domain verification — filled in later, in step 7
OPENAI_APPS_CHALLENGE=

BROKER_HOST_PORT=8020
TRUST_FORWARDED_FOR=true
SSRF_ALLOW_HTTP=false
SSRF_ALLOW_PRIVATE=false
EOF

chmod 600 .env
```

Note: `DATABASE_URL`/`REDIS_URL` embed the same password a second time —
if you ever rotate `POSTGRES_PASSWORD`/`REDIS_PASSWORD` by hand later,
update both places or the broker won't be able to connect.

If `python3 -c "import cryptography"` fails on the host (no package
installed), generate the key using the app image instead, after building it
in step 3:
```bash
docker compose build broker
docker compose run --rm broker python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# paste the output into BROKER_TOKEN_ENCRYPTION_KEY in .env
```

---

## 3. Build and start the stack

```bash
cd /opt/mcp-broker
docker compose up -d --build
```

Verify:
```bash
docker compose ps
# expect postgres, redis, broker all "Up" (postgres/redis "healthy")

docker compose logs broker --tail=50
# expect a line: broker_ready

docker ps -a
# confirm anything that was already running before this command is still Up, unchanged

curl http://localhost:8020/healthz
# expect: {"status":"ok","service":"miniorange-mcp-gateway"}

curl http://localhost:8020/.well-known/oauth-authorization-server
# expect JSON with "issuer":"https://YOUR_DOMAIN"
```

---

## 4. Wire it into the web server for YOUR_DOMAIN

The broker needs these paths reachable at the domain root over HTTPS:

```
/.well-known/oauth-authorization-server
/.well-known/oauth-protected-resource
/.well-known/openai-apps-challenge
/authorize
/callback
/token
/register
/preflight
/disconnect
/healthz
/mcp              (prefix — also matches /mcp/{label})
/static/          (prefix)
```

All proxy to `http://127.0.0.1:8020` (or whatever `BROKER_HOST_PORT` you set).

### If the target uses nginx
Add, inside the existing `server { }` block for YOUR_DOMAIN, before any
catch-all `location /`:

```nginx
location = /.well-known/oauth-authorization-server { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /.well-known/oauth-protected-resource   { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /.well-known/openai-apps-challenge      { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /authorize   { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /callback    { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /token       { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /register    { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /preflight   { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /disconnect  { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location = /healthz     { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location /mcp           { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location /static/       { proxy_pass http://127.0.0.1:8020; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
```
Then: `sudo nginx -t && sudo systemctl reload nginx`.

### If the target uses Apache (httpd)
Add, inside the `<VirtualHost *:443>` block for YOUR_DOMAIN:

```apache
ProxyPass        "/.well-known/oauth-authorization-server" "http://127.0.0.1:8020/.well-known/oauth-authorization-server"
ProxyPassReverse "/.well-known/oauth-authorization-server" "http://127.0.0.1:8020/.well-known/oauth-authorization-server"
ProxyPass        "/.well-known/oauth-protected-resource" "http://127.0.0.1:8020/.well-known/oauth-protected-resource"
ProxyPassReverse "/.well-known/oauth-protected-resource" "http://127.0.0.1:8020/.well-known/oauth-protected-resource"
ProxyPass        "/.well-known/openai-apps-challenge" "http://127.0.0.1:8020/.well-known/openai-apps-challenge"
ProxyPassReverse "/.well-known/openai-apps-challenge" "http://127.0.0.1:8020/.well-known/openai-apps-challenge"
ProxyPass        "/authorize" "http://127.0.0.1:8020/authorize"
ProxyPassReverse "/authorize" "http://127.0.0.1:8020/authorize"
ProxyPass        "/callback" "http://127.0.0.1:8020/callback"
ProxyPassReverse "/callback" "http://127.0.0.1:8020/callback"
ProxyPass        "/token" "http://127.0.0.1:8020/token"
ProxyPassReverse "/token" "http://127.0.0.1:8020/token"
ProxyPass        "/register" "http://127.0.0.1:8020/register"
ProxyPassReverse "/register" "http://127.0.0.1:8020/register"
ProxyPass        "/preflight" "http://127.0.0.1:8020/preflight"
ProxyPassReverse "/preflight" "http://127.0.0.1:8020/preflight"
ProxyPass        "/disconnect" "http://127.0.0.1:8020/disconnect"
ProxyPassReverse "/disconnect" "http://127.0.0.1:8020/disconnect"
ProxyPass        "/healthz" "http://127.0.0.1:8020/healthz"
ProxyPassReverse "/healthz" "http://127.0.0.1:8020/healthz"
ProxyPass        "/mcp" "http://127.0.0.1:8020/mcp"
ProxyPassReverse "/mcp" "http://127.0.0.1:8020/mcp"
ProxyPass        "/static/" "http://127.0.0.1:8020/static/"
ProxyPassReverse "/static/" "http://127.0.0.1:8020/static/"
```

**If this vhost has any kind of global auth wall** (Basic Auth, IP
allowlist, a `<Location "/">` block requiring credentials — check for it
before assuming it's open), you must exempt these same paths, or
OpenAI/ChatGPT's requests will get a 401/403 before ever reaching the
broker (it has no way to supply interactive credentials). The reliable way
to do this in Apache — a plain `SetEnvIf`-based allowlist can still leak a
`WWW-Authenticate` challenge because auth and authorization run as separate
phases — is a dedicated `LocationMatch` with `AuthMerging Off`:

```apache
<LocationMatch "^/(\.well-known/(oauth-authorization-server|oauth-protected-resource|openai-apps-challenge)|authorize|callback|token|register|preflight|disconnect|healthz|mcp(/.*)?|static/.*)$">
    AuthMerging Off
    Require all granted
</LocationMatch>
```

Back up the vhost file before editing, then validate and reload (never
`restart`, which drops other sites' active connections):
```bash
sudo cp -a /etc/httpd/conf/YOUR_VHOST_FILE /etc/httpd/conf/YOUR_VHOST_FILE.bak.$(date +%Y%m%d_%H%M%S)
sudo apachectl configtest      # must say "Syntax OK"
sudo systemctl reload httpd
```

If there's also a plain-HTTP (port 80) vhost for this domain, mirror the
same specific `ProxyPass` rules there too — don't blanket-proxy all of `/`,
since that would swallow unrelated HTTP:80 traffic for anything else this
server hosts.

---

## 5. Verify end-to-end over the real domain

```bash
curl -i https://YOUR_DOMAIN/healthz
# 200, {"status":"ok",...}, no WWW-Authenticate header

curl -i https://YOUR_DOMAIN/.well-known/oauth-authorization-server
# 200, JSON with issuer/authorization_endpoint/token_endpoint on https://YOUR_DOMAIN

curl -i https://YOUR_DOMAIN/.well-known/oauth-protected-resource
# 200

# Spot-check that whatever else this server hosts still behaves as before —
# same status codes / same auth challenges it had prior to this change.
```

---

## 6. Register with OpenAI / ChatGPT

1. In the OpenAI developer portal, register the app with Gateway URL
   `https://YOUR_DOMAIN/mcp`.
2. Copy the verification token OpenAI gives you.
3. On the server:
   ```bash
   cd /opt/mcp-broker
   # edit .env, set OPENAI_APPS_CHALLENGE=<token>
   docker compose restart broker
   curl https://YOUR_DOMAIN/.well-known/openai-apps-challenge
   ```
4. Click Verify in the OpenAI portal.

---

## 7. Survive a reboot

Docker Compose services restart automatically unless stopped manually, as
long as Docker itself starts on boot:
```bash
sudo systemctl enable docker
```
For belt-and-suspenders, add `restart: unless-stopped` to each service in
`docker-compose.yml`.

---

## Quick reference

```bash
# Live broker logs (auto-reloads on .py edits — see below)
docker compose -f /opt/mcp-broker/docker-compose.yml logs -f broker

# After editing a .env value (env is read once at container start)
docker compose restart broker

# After changing requirements.txt, Dockerfile, or docker-compose.yml
docker compose up -d --build

# Ordinary .py code edits under backend/app — no command needed, uvicorn
# --reload picks them up automatically since ./backend is bind-mounted
```
