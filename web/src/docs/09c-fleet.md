# Many machines: the fleet server

For more than one machine, run a fleet server. Machines (agents) send their alerts to it and fetch **signed policy** from it. You look at everything in one place.

## The important safety property

The server holds **no signing key**. Policy is signed by the operator on their own computer, and every agent checks the signature itself before applying it. A stolen or hacked fleet server can hide alerts, but it cannot change what your machines do. Each policy has a version that must go up, so an old signed policy cannot be replayed.

## Set it up

On the server:

```
aegisd --state /var/lib/aegis-fleet fleet init --operator-pub operator.pub --agent web-1 --agent db-1
aegisd --state /var/lib/aegis-fleet fleet serve        # listens on 127.0.0.1:7900
```

`fleet init` prints one token per machine, plus a viewer and an admin token. Put TLS in front with a reverse proxy (nginx, Caddy). The server speaks plain HTTP and refuses non-loopback addresses unless you pass `--allow-remote`.

On each machine, in its rules file:

```toml
[notify]
fleet_url = "https://fleet.example.com"
fleet_token = "the token for this machine"
```

The machine now sends every alert, and checks in once a minute (version and policy in force). Its name is the name on its token, never what it claims.

## Signed policy

```
aegisd policy-sign --key operator.key --rules fleet-rules.toml --version 3 > policy.json
aegisd fleet publish --url https://fleet.example.com --token ADMIN_TOKEN --policy policy.json
```

Agents fetch it within a minute, verify it, check the rules are valid, and apply them. The machine's own `[notify]` section is kept, so a policy can never redirect where a machine reports. The policy in force is saved as `applied-policy.json` and re-checked at every start. Without a fleet server, copy `policy.json` there yourself.

## The web page

Open the server's address in a browser (`https://fleet.example.com/`). Sign in with a viewer or admin token, or let your SSO proxy do it. You see every machine and whether it is online, quiet or slow to check in, the policy version each runs, and a filterable list of alerts. An admin can also choose a `policy.json` and publish it; the server still checks the signature and that the version rises.

![The fleet page showing three machines and their alerts](/dashboard/17-fleet-page.png)

- The token stays in that browser tab only and is gone when the tab closes.
- The page is read-only apart from publishing. It cannot release an incident; that still needs a signed token on the machine itself.
- Alert text comes from the machines, so the page only ever shows it as plain text, and the server tells the browser to run nothing but its own two files.

## Roles and sign-in

| Role | Can do |
|---|---|
| agent | report alerts and fetch policy (one per machine) |
| viewer | see machines and alerts |
| admin | also publish a new signed policy |

People sign in with a bearer token, or through an SSO proxy (oauth2-proxy, Authelia, Cloudflare Access) that sets a header such as `X-Forwarded-User`. Set `sso_header` in `fleet.toml` and list users with roles. The header is trusted **only** for requests that arrive from the same machine, i.e. from the proxy.

```
aegisd fleet status --url https://fleet.example.com --token VIEWER_TOKEN
```

## Single sign-on with OpenID Connect

For people who sign in with Google, Microsoft Entra, Okta, Keycloak or another OpenID Connect provider, add this to `fleet.toml`:

```toml
[oidc]
issuer = "https://accounts.example.com"
client_id = "aegis-fleet"
client_secret = "from your provider"
redirect_url = "https://fleet.example.com/auth/callback"

[[user]]
name = "alice@example.com"
role = "admin"
```

In your provider, register `redirect_url` as an allowed redirect for a confidential web application. The page then shows **Sign in with single sign-on**. Only people listed as `[[user]]`, named by their verified email address (or by another claim, set with `user_claim`), can sign in, and each gets the role you gave them. Everyone else is refused, even with a valid token, and every sign-in or refusal goes in the audit log.

How it stays safe: the server uses the authorization code flow with PKCE, a one-use `state` and a `nonce`. It fetches the ID token itself from the provider over TLS and checks issuer, audience, expiry and nonce. A browser never hands it a token to trust. The session is an HttpOnly cookie, lasting eight hours, and anything that changes data needs an extra header that another website cannot add. `issuer` and `redirect_url` must be `https://`.

Not done: a provider's group claims are not mapped to roles (list people one by one), and sessions are forgotten when the server restarts. It has been tested against a stand-in provider, not yet against a live one.

## What the fleet server does not have

- **No SAML.** OpenID Connect is built in; for SAML use a proxy.
- **No remote unlock.** Releasing an incident still needs a signed token on that machine, on purpose.
- It keeps the last 5000 alerts in memory; the tamper-evident audit log in its state folder is the permanent record.
