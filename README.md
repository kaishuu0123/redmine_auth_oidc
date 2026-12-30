# Redmine Auth OIDC

Log in to Redmine / RedMica with an external identity provider using OpenID Connect
(authorization code flow with PKCE). Password login keeps working, so a wrong provider setting
never locks the administrator out.

日本語: [README_ja.md](README_ja.md)

## Requirements

- Redmine 6.1 or 7.0, or RedMica 4.2
- Ruby 3.2 or later (RedMica 4.2 needs 3.3 or later)
- MySQL, MariaDB, PostgreSQL or SQLite

The only identity provider it has been tried with is Keycloak 26.8 (login, account creation and
sudo mode re-authentication). Entra ID, Okta and Google have not been tried.

The only additional gem is [jwt](https://github.com/jwt/ruby-jwt) 3.2.0 or later.

## Installation

```sh
cd /path/to/redmine
git clone https://github.com/kaishuu0123/redmine_auth_oidc.git plugins/redmine_auth_oidc   # keep this directory name
bundle install
bundle exec rails redmine:plugins:migrate RAILS_ENV=production
```

Restart Redmine and open "Administration > Plugins > Redmine Auth OIDC > Configure".

To uninstall:

```sh
bundle exec rails redmine:plugins:migrate NAME=redmine_auth_oidc VERSION=0 RAILS_ENV=production
rm -rf plugins/redmine_auth_oidc
```

## Before you start

- Set **Host name and path** and **Protocol** in "Administration > Settings > General" to the URL your users use.
  The redirect URI (`https://<host name and path>/oidc/callback`) is built from them. A user who reaches
  Redmine by another host name cannot log in, because the session is not carried over.
- Use HTTPS in production. Provider URLs must be HTTPS (HTTP is allowed only for `localhost` / `127.0.0.1`).
- The Redmine server must be able to reach the provider over HTTPS (the `https_proxy` environment variable is honored).

## Settings

### Defaults

"Automatic user creation" is **on**. **Everybody who can authenticate at the identity provider can get a
Redmine account** (an active one, even if self-registration is disabled). To limit who can, restrict the
assignment at the provider or turn this setting off. With Google (issuer `https://accounts.google.com`), no
accounts are created while **Allowed Google Workspace domains** is empty.

To connect existing users to the provider, turn on linking by the user or by email address (both off by
default). With both off, a login fails if the email address at the provider belongs to an existing user; otherwise another, new account is created.

### All settings

| Setting | Description |
| --- | --- |
| Issuer URL | Must match `issuer` in the discovery document exactly, including a trailing `/` |
| Client ID / Client secret | The secret is never shown again; leave it empty to keep it. It is encrypted if `database_cipher_key` is set in `config/configuration.yml`. Leave empty for a public client |
| Scopes | `openid profile email` by default |
| Linking by users | Off by default. When on, users link from "My account" |
| Link by email address | Off by default (see below) |
| Automatic user creation | On by default (see below) |
| Allowed Google Workspace domains | Requires the `hd` claim of the ID token to be one of them (Google only) |
| Claim names for user information | Claims used for login, email, first name, last name and verified email |

## Re-authentication for sensitive actions (sudo mode)

Redmine asks for the password again before actions such as showing the API key or managing users
(`sudo_mode`, on by default). Users whose account was created through OpenID Connect do not know their
password, so users who logged in with OpenID Connect are handled in one of two ways.

Unlike a password login, logging in does not by itself count as a confirmation, because a user with a session at the
provider gets in without entering anything. It does when the provider authenticated the user during that login
(a recent `auth_time`).

- **Authenticate again at the provider (default)**: a button above the password field sends the user to the
  provider with `prompt=login` and `max_age=0`, and the `auth_time` of the returned ID token is checked.
  A provider that ignores the request makes the re-authentication fail. Input is not carried over, so the
  action has to be repeated. Users who have a password can still use it.
- **"Password confirmation" (off by default)**: for providers that do not support this re-authentication.
  Users who logged in with OpenID Connect are not asked, which also removes the protection against somebody
  else using a session left open. Users who logged in with a password are still asked.

Google does not support re-authentication requests
([documentation](https://developers.google.com/identity/siwg/security-bundle)). With Google, turn on
the "Password confirmation" option.

## Logout (RP-Initiated Logout)

Normally, logging out of Redmine leaves you logged in at the provider, so pressing the button again logs you in without
a password. With "Logout at the provider" (off by default), users who logged in with OpenID Connect are also logged out
at the provider when they log out. This affects other services using the same provider.

- Register the post logout redirect URI (`https://<host name and path>/`) at the provider too.
- If the provider does not support it (no `end_session_endpoint` in the discovery document), only Redmine is logged out.
- The ID token is kept on the server to pass it to the provider (encrypted if `database_cipher_key` is set).

| Example providers | RP-Initiated Logout |
| --- | --- |
| Keycloak | Supported |
| Microsoft Entra ID | Supported |
| Okta | Supported |
| Google | Not supported |


## Linking accounts

Users are identified by the pair `(iss, sub)`, so changing an email address or a login has no effect.

1. **By the user** (only when "Users may link their account" is on): log in with the password and choose "My account > OpenID Connect > Link my account".
   A security notification is sent to the user. Administrator accounts can only be linked this way.
2. **By email address** (if enabled): only when all of these are true.
   - The provider returns a verified email address (`email_verified` is true)
   - The address is the **default** address of an active user
   - That user is not an administrator and has no other identity of the same provider
3. **Automatic account creation** (on by default): follows "Administration > Settings > Authentication > Self-registration".

| Self-registration | What automatic creation does |
| --- | --- |
| Disabled | Created as active |
| Account activation by email | Active if the address is verified, otherwise an activation email is sent |
| Manual account activation | Created as registered; administrators are notified |
| Automatic account activation | Created as active |

The login is taken from the login claim (`preferred_username` by default), or else the email address.
Nothing is created if both are taken. Allowed and denied email domains apply. Automatic creation fails
if there are required user custom fields.

Administrators can list and remove links under "Administration > OpenID Connect accounts".

### The email address of the provider is trusted

Automatic creation makes an active account even when the provider reports the email address as unverified. If users
can set somebody else's address at the provider without verification, they can create the account for that address
first, and its real owner would share it after using "Lost password". With such a provider, turn automatic user
creation off, or set self-registration to manual activation.

### Before you enable linking by email address

Redmine lets users change their email address without proving they own it. Somebody can register another
person's address, who is not yet in Redmine, on their own account; when that person first logs in with
OpenID Connect, they are linked to that account. Enable this only where you can trust your Redmine users,
and turn it off again when the migration is over.

## Provider setup

Names in the administration consoles may change. Register the redirect URI shown on the plugin settings page.

### Microsoft Entra ID (not tried)

1. In the Entra admin center, "Entra ID > App registrations > New registration", choose
   **accounts in this organizational directory only (single tenant)**.
2. Under "Authentication", add the "Web" platform and the redirect URI. The implicit and hybrid flow checkboxes are not needed.
3. Create a client secret under "Certificates & secrets" and note its **value** (it expires).
4. Under "Token configuration > Add optional claim", add `email` to the ID token, and `given_name` / `family_name` if needed.
5. Issuer URL: `https://login.microsoftonline.com/<directory (tenant) ID>/v2.0`
   (`common`, `organizations` and `consumers` do not work because the issuer does not match).

Notes:

- Entra ID usually does not return `email_verified`, so linking by email does not happen by default. If you
  need it, add the optional claim `xms_edov` (whether the email domain owner is verified; `email` is also
  required) and set "Email verified flag" to `xms_edov`. It may need a change in the application manifest.
  Check that the issued token really contains it.
- The `email` claim can be changed and Microsoft advises against using it for authorization. Prefer linking by the user.
- `sub` differs per application. If you register the application again, users have to link again.

References: [OpenID Connect](https://learn.microsoft.com/entra/identity-platform/v2-protocols-oidc) /
[Optional claims](https://learn.microsoft.com/entra/identity-platform/optional-claims-reference)

### Okta (not tried)

1. "Applications > Create App Integration", choose "OIDC - OpenID Connect" and "Web Application".
2. Grant type "Authorization Code"; add the redirect URI to "Sign-in redirect URIs".
3. Assign users, and note the Client ID and Client secret.
4. Issuer URL, depending on the authorization server:
   - Org authorization server: `https://<Okta domain>`
   - Custom authorization server: `https://<Okta domain>/oauth2/default` (`default` is its ID)

Claims missing from the ID token, such as `email`, are read from the UserInfo endpoint.

Reference: [Authorization servers](https://developer.okta.com/docs/concepts/auth-servers/)

### Keycloak

1. "Clients > Create client" in the realm, Client type "OpenID Connect".
2. Turn "Client authentication" on and enable "Standard flow".
3. Add the redirect URI to "Valid redirect URIs".
4. Note the client secret on the "Credentials" tab. To enforce PKCE, set Code challenge method to `S256`.
5. Issuer URL: `https://<Keycloak host>/realms/<realm>`

To link by email address, "Email verified" of the user must be on.

### Google (not tried)

1. Create a "Web application" client under "Google Auth Platform > Clients" in the Google Cloud console.
2. Add the redirect URI to "Authorized redirect URIs" and note the client ID and secret.
3. Plugin settings:
   - Issuer URL: `https://accounts.google.com`
   - **Allowed Google Workspace domains**: your domain, for example `example.com`

Without a domain, any Google account gets as far as authentication. No users are created
until a domain is set. Google does not return `preferred_username`, so created users get their email address as login.

Reference: [OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)

## Security

- A new state, nonce and PKCE (S256) verifier every time, valid for 10 minutes and usable once.
- The ID token signature (JWKS, with key rotation), `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce` and `sub`
  are verified. Only RS / PS / ES algorithms are accepted; `none` and HMAC are refused.
- After login Redmine behaves as usual (new session, locked users refused, two-factor authentication, forced
  password change, `back_url` validation). Redmine's two-factor authentication is not skipped even if the
  provider used multiple factors.
- The authorization code and client secret are filtered from logged parameters. Tokens are not logged. The only one stored is the ID token, when logout at the provider (below) is enabled.

## Limitations

- Logging out at the provider does not log out of Redmine.
- "Stay logged in" (autologin) is not supported.
- Disabling a user at the provider does not lock the Redmine account. The password and API key keep working,
  so lock the user in Redmine too.
- Created users get a random password. "Lost password" can set one.
- No JWE (encrypted ID tokens), EdDSA, signed UserInfo responses or `private_key_jwt`.
- Only one provider.
- REST API authentication is unchanged.

## Tests

In the Redmine directory, with the plugin in `plugins/redmine_auth_oidc`:

```sh
bundle exec rails redmine:plugins:migrate RAILS_ENV=test
bundle exec rails redmine:plugins:test NAME=redmine_auth_oidc RAILS_ENV=test
```

## License

GPL-2.0-or-later ([LICENSE](LICENSE))
