"""The sign-in providers a project's end users can use, and how each one's answer becomes a profile.

Each built-in provider is a Spec: its endpoints (or OIDC discovery from an issuer the project
enters: GitLab, Keycloak), default scopes, how the token endpoint wants the client authenticated,
whether it takes PKCE, the extra fields the console asks for, and setup help. `profile` turns the
provider's answer into (subject, email, email_verified, name, avatar):

  * OpenID Connect providers (Google, Apple, Microsoft, LinkedIn, Slack, GitLab, Keycloak, custom
    OIDC): the validated ID token's claims (strata/oauth/jose.py); `email_verified` must be true (or
    the string "true", as Apple sends it). Microsoft vouches for an email only with `xms_edov`.
  * OAuth 2.0 providers: their user API, read with the access token. Where the API says whether
    the email is verified (GitHub's and Bitbucket's email lists, Discord's `verified`, Kakao's
    `is_email_verified`, Zoom's `verified`), that decides; where the provider only ever releases
    verified addresses (Facebook, Figma, Notion, Twitch, WorkOS, X's `confirmed_email`), the email
    counts as verified, as Supabase treats them; Spotify's never does.

The subject is the provider's stable user ID (never the email, which can change hands). Custom
providers (`custom:<slug>`) are OAuth 2.0 (authorization, token and userinfo URLs entered) or OIDC
(an issuer, discovered), with attribute mapping: dotted claim paths for the subject, email,
email_verified, name and avatar. Their URLs must be public https addresses (TM-OAUTH-6): checked
when saved, and again by outbound on every call.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from ... import errors

SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
SCOPE = re.compile(r"^[A-Za-z0-9_.:/@+-]{1,100}$")
TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,99}$")
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
APPLE_ID = re.compile(r"^[A-Z0-9]{10}$")
PASSTHROUGH = re.compile(r"^[A-Za-z0-9_.:-]{1,200}$")
PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".localdomain", ".intranet",
                    ".corp", ".private")


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    help: str = ""
    required: bool = False
    kind: str = "text"  # text | url | bool | select
    options: tuple = ()
    default: object = None
    placeholder: str = ""


@dataclass(frozen=True)
class Spec:
    slug: str
    name: str
    protocol: str                  # oidc | oauth2
    scopes: str
    console: str                   # where the app is created
    steps: str                     # what to do there
    authorize_url: str = ""
    token_url: str = ""
    userinfo_url: str = ""
    jwks_uri: str = ""
    issuer: str = ""
    discovery: bool = False        # endpoints from the issuer's discovery document
    token_auth: str = "post"       # post (in the form) | basic (HTTP Basic) | json (JSON body + Basic)
    pkce: bool = True              # sends a PKCE challenge to the provider
    nonce: bool = True             # OIDC: a nonce in the request, checked in the ID token
    profile: str = "oidc"
    fields: tuple = ()
    client_id_label: str = "Client ID"
    secret_label: str = "Client secret"
    secret_help: str = ""
    response_mode: str | None = None
    extra_params: dict = field(default_factory=dict)
    passthrough: tuple = ()        # query parameters the app may pass on to the provider's authorize page


GOOGLE = Spec(
    "google", "Google", "oidc", "openid email profile",
    "Google Cloud console → APIs & Services → Credentials (https://console.cloud.google.com/apis/credentials)",
    "Configure the OAuth consent screen, then Create credentials → OAuth client ID → Web application. "
    "Under Authorized redirect URIs, add the Callback URL below. Copy the client ID and secret here.",
    authorize_url="https://accounts.google.com/o/oauth2/v2/auth", token_url="https://oauth2.googleapis.com/token",
    jwks_uri="https://www.googleapis.com/oauth2/v3/certs", issuer="https://accounts.google.com",
    userinfo_url="https://openidconnect.googleapis.com/v1/userinfo")

SPECS: dict[str, Spec] = {s.slug: s for s in [
    GOOGLE,
    Spec("facebook", "Facebook", "oauth2", "email public_profile",
         "Meta for Developers → My Apps → Create app (https://developers.facebook.com/apps)",
         "Add the Facebook Login product. Under Facebook Login → Settings, add the Callback URL below to Valid "
         "OAuth Redirect URIs. The App ID and App secret are under App settings → Basic.",
         authorize_url="https://www.facebook.com/v19.0/dialog/oauth",
         token_url="https://graph.facebook.com/v19.0/oauth/access_token",
         userinfo_url="https://graph.facebook.com/v19.0/me?fields=id,name,email,picture",
         pkce=False, profile="facebook", client_id_label="App ID", secret_label="App secret"),
    Spec("apple", "Apple", "oidc", "name email",
         "Apple Developer → Certificates, Identifiers & Profiles (https://developer.apple.com/account/resources)",
         "Create an App ID with Sign in with Apple, then a Services ID for the web: its identifier is the client ID "
         "here. Configure it with your domain and the Callback URL below as a Return URL. Create a key with Sign in "
         "with Apple enabled and download the .p8 file once: paste its contents here, with the key ID and your "
         "team ID.",
         authorize_url="https://appleid.apple.com/auth/authorize", token_url="https://appleid.apple.com/auth/token",
         jwks_uri="https://appleid.apple.com/auth/keys", issuer="https://appleid.apple.com", pkce=False,
         response_mode="form_post", profile="apple", client_id_label="Services ID",
         secret_label="Private key (.p8)", secret_help="Paste the whole file, from -----BEGIN PRIVATE KEY----- on. "
                                                       "Strata signs a short-lived client secret with it for each sign-in.",
         fields=(Field("team_id", "Team ID", "10 characters, top right of the developer site.", True,
                       placeholder="A1B2C3D4E5"),
                 Field("key_id", "Key ID", "10 characters, shown with the key.", True, placeholder="ABC123DEFG"))),
    Spec("azure", "Microsoft (Azure / Entra ID)", "oidc", "openid email profile",
         "Microsoft Entra admin center → App registrations → New registration (https://entra.microsoft.com)",
         "Choose who can sign in, and add a Web redirect URI: the Callback URL below. Under Certificates & "
         "secrets, create a client secret and copy its Value. The Application (client) ID is on the Overview.",
         authorize_url="https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
         token_url="https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
         jwks_uri="https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys", profile="azure",
         client_id_label="Application (client) ID",
         fields=(Field("tenant", "Tenant", "common (any work, school or personal account), organizations, consumers, "
                       "or your directory's tenant ID or domain to allow only its users.", default="common",
                       placeholder="common"),)),
    Spec("twitter", "X (Twitter)", "oauth2", "users.read tweet.read users.email",
         "X Developer Portal → Projects & Apps → your app → User authentication settings "
         "(https://developer.x.com/en/portal/dashboard)",
         "Turn on OAuth 2.0, type Web App (a confidential client), add the Callback URL below. Copy the OAuth 2.0 "
         "Client ID and Client Secret (not the API key). Ask for the email permission to receive confirmed emails.",
         authorize_url="https://x.com/i/oauth2/authorize", token_url="https://api.x.com/2/oauth2/token",
         userinfo_url="https://api.x.com/2/users/me?user.fields=profile_image_url,confirmed_email",
         token_auth="basic", profile="twitter"),
    Spec("github", "GitHub", "oauth2", "read:user user:email",
         "GitHub → Settings → Developer settings → OAuth Apps → New OAuth App (https://github.com/settings/developers)",
         "Set the Authorization callback URL to the Callback URL below. Generate a client secret and copy it here.",
         authorize_url="https://github.com/login/oauth/authorize", token_url="https://github.com/login/oauth/access_token",
         userinfo_url="https://api.github.com/user", profile="github"),
    Spec("gitlab", "GitLab", "oidc", "openid email profile",
         "GitLab → User settings (or a group's settings) → Applications (https://gitlab.com/-/user_settings/applications)",
         "Add a confidential application with the scopes openid, email and profile, and the Callback URL below as "
         "the redirect URI. For a self-managed GitLab, enter its URL: it must be reachable on the public internet.",
         discovery=True, profile="oidc", client_id_label="Application ID", secret_label="Secret",
         fields=(Field("url", "GitLab URL", "https://gitlab.com, or your self-managed GitLab's public https address.",
                       kind="url", default="https://gitlab.com", placeholder="https://gitlab.com"),)),
    Spec("bitbucket", "Bitbucket", "oauth2", "account email",
         "Bitbucket → Workspace settings → OAuth consumers → Add consumer (https://bitbucket.org/account/settings/)",
         "Set the Callback URL to the one below, check This is a private consumer, and give it the Account: Email "
         "and Read permissions. Copy the Key (client ID) and Secret.",
         authorize_url="https://bitbucket.org/site/oauth2/authorize",
         token_url="https://bitbucket.org/site/oauth2/access_token", userinfo_url="https://api.bitbucket.org/2.0/user",
         pkce=False, token_auth="basic", profile="bitbucket", client_id_label="Key"),
    Spec("discord", "Discord", "oauth2", "identify email",
         "Discord Developer Portal → Applications → New Application → OAuth2 (https://discord.com/developers/applications)",
         "Add the Callback URL below under Redirects. Copy the Client ID and reset/copy the Client Secret.",
         authorize_url="https://discord.com/oauth2/authorize", token_url="https://discord.com/api/oauth2/token",
         userinfo_url="https://discord.com/api/users/@me", pkce=False, profile="discord"),
    Spec("figma", "Figma", "oauth2", "current_user:read",
         "Figma → Developers → My apps → Create a new app (https://www.figma.com/developers/apps)",
         "Add the Callback URL below as a redirect URL and copy the client ID and secret.",
         authorize_url="https://www.figma.com/oauth", token_url="https://api.figma.com/v1/oauth/token",
         userinfo_url="https://api.figma.com/v1/me", pkce=False, token_auth="basic", profile="figma"),
    Spec("kakao", "Kakao", "oauth2", "account_email profile_image profile_nickname",
         "Kakao Developers → My Application → Add an application (https://developers.kakao.com/console/app)",
         "Under Kakao Login, turn it on and add the Callback URL below as a Redirect URI; ask for consent to "
         "account_email. The REST API key is the client ID; create a Client Secret under Security.",
         authorize_url="https://kauth.kakao.com/oauth/authorize", token_url="https://kauth.kakao.com/oauth/token",
         userinfo_url="https://kapi.kakao.com/v2/user/me", pkce=False, profile="kakao", client_id_label="REST API key"),
    Spec("keycloak", "Keycloak", "oidc", "openid email profile",
         "Keycloak admin console → your realm → Clients → Create client",
         "OpenID Connect, Client authentication on, Standard flow. Add the Callback URL below to Valid redirect "
         "URIs; the secret is on the Credentials tab. The realm URL is https://<keycloak host>/realms/<realm>: it "
         "must be reachable on the public internet.",
         discovery=True, profile="oidc",
         fields=(Field("realm_url", "Realm URL", "https://<keycloak host>/realms/<realm> (public https).", True,
                       kind="url", placeholder="https://auth.example.com/realms/myrealm"),)),
    Spec("linkedin", "LinkedIn", "oidc", "openid profile email",
         "LinkedIn Developers → My apps → Create app (https://www.linkedin.com/developers/apps)",
         "On Products, add Sign In with LinkedIn using OpenID Connect. On Auth, add the Callback URL below as an "
         "Authorized redirect URL and copy the Client ID and Primary Client Secret.",
         authorize_url="https://www.linkedin.com/oauth/v2/authorization",
         token_url="https://www.linkedin.com/oauth/v2/accessToken", jwks_uri="https://www.linkedin.com/oauth/openid/jwks",
         issuer="https://www.linkedin.com/oauth", pkce=False, profile="oidc"),
    Spec("notion", "Notion", "oauth2", "",
         "Notion → Settings → Connections → Develop or manage integrations → New integration "
         "(https://www.notion.so/my-integrations)",
         "Make it a Public integration, add the Callback URL below as a Redirect URI, and copy the OAuth client ID "
         "and secret.",
         authorize_url="https://api.notion.com/v1/oauth/authorize", token_url="https://api.notion.com/v1/oauth/token",
         pkce=False, token_auth="json", profile="notion", extra_params={"owner": "user"}),
    Spec("slack", "Slack", "oidc", "openid email profile",
         "Slack API → Your Apps → Create New App (https://api.slack.com/apps)",
         "Under OAuth & Permissions, add the Callback URL below as a Redirect URL. Copy the Client ID and Client "
         "Secret from Basic Information. (Sign in with Slack, OpenID Connect.)",
         authorize_url="https://slack.com/openid/connect/authorize", token_url="https://slack.com/api/openid.connect.token",
         jwks_uri="https://slack.com/openid/connect/keys", issuer="https://slack.com", pkce=False, profile="oidc"),
    Spec("spotify", "Spotify", "oauth2", "user-read-email user-read-private",
         "Spotify for Developers → Dashboard → Create app (https://developer.spotify.com/dashboard)",
         "Add the Callback URL below as a Redirect URI, then copy the Client ID and Client secret from Settings. "
         "Spotify doesn't verify emails, so Spotify users never link to an existing account by email.",
         authorize_url="https://accounts.spotify.com/authorize", token_url="https://accounts.spotify.com/api/token",
         userinfo_url="https://api.spotify.com/v1/me", profile="spotify"),
    Spec("twitch", "Twitch", "oauth2", "user:read:email",
         "Twitch Developer Console → Applications → Register Your Application (https://dev.twitch.tv/console/apps)",
         "Add the Callback URL below as an OAuth Redirect URL, category Website Integration, client type "
         "Confidential. Copy the Client ID and create a New Secret.",
         authorize_url="https://id.twitch.tv/oauth2/authorize", token_url="https://id.twitch.tv/oauth2/token",
         userinfo_url="https://api.twitch.tv/helix/users", pkce=False, profile="twitch"),
    Spec("workos", "WorkOS", "oauth2", "",
         "WorkOS dashboard → Redirects and API keys (https://dashboard.workos.com)",
         "Add the Callback URL below as a Redirect URI. The client ID is on the API keys page and the API key is "
         "the client secret. Your app passes connection=, organization= or provider= to /authorize.",
         authorize_url="https://api.workos.com/sso/authorize", token_url="https://api.workos.com/sso/token",
         pkce=False, profile="workos", secret_label="API key", passthrough=("connection", "organization", "provider")),
    Spec("zoom", "Zoom", "oauth2", "user:read:user",
         "Zoom App Marketplace → Develop → Build App → General App (https://marketplace.zoom.us/develop/create)",
         "Set the OAuth Redirect URL and add it to the allow list: the Callback URL below. Add the scope "
         "user:read:user, and copy the Client ID and Client Secret.",
         authorize_url="https://zoom.us/oauth/authorize", token_url="https://zoom.us/oauth/token",
         userinfo_url="https://api.zoom.us/v2/users/me", token_auth="basic", profile="zoom"),
]}

CUSTOM_FIELDS = (
    Field("name", "Display name", "Shown on your sign-in button, for example Acme SSO.", True, placeholder="Acme SSO"),
    Field("type", "Type", "OIDC discovers everything from the issuer; OAuth 2.0 needs the three URLs.", True,
          kind="select", options=(("oidc", "OpenID Connect"), ("oauth2", "OAuth 2.0")), default="oidc"),
    Field("issuer", "Issuer URL (OIDC)", "Its /.well-known/openid-configuration is read.", kind="url",
          placeholder="https://idp.example.com"),
    Field("authorization_url", "Authorization URL (OAuth 2.0)", kind="url",
          placeholder="https://idp.example.com/oauth/authorize"),
    Field("token_url", "Token URL (OAuth 2.0)", kind="url", placeholder="https://idp.example.com/oauth/token"),
    Field("userinfo_url", "Userinfo URL (OAuth 2.0)", kind="url", placeholder="https://idp.example.com/oauth/userinfo"),
    Field("scopes", "Scopes", "Space-separated.", placeholder="openid email profile"),
    Field("pkce", "Send a PKCE challenge", "Turn off only if the provider rejects it.", kind="bool", default=True),
    Field("token_auth", "Client authentication", kind="select",
          options=(("post", "In the request body"), ("basic", "HTTP Basic")), default="post"),
    Field("map_subject", "Subject claim", "The provider's stable user ID.", placeholder="sub"),
    Field("map_email", "Email claim", placeholder="email"),
    Field("map_email_verified", "Email verified claim", "Without it, emails count as unverified.",
          placeholder="email_verified"),
    Field("map_name", "Name claim", placeholder="name"),
    Field("map_avatar", "Avatar claim", placeholder="picture"),
)
CUSTOM_DEFAULTS = {"map_subject": "sub", "map_email": "email", "map_email_verified": "email_verified",
                   "map_name": "name", "map_avatar": "picture"}


def is_custom(slug: str) -> bool:
    return slug.startswith("custom:") and bool(SLUG.match(slug[7:]))


def known(slug: str) -> bool:
    return slug in SPECS or is_custom(slug)


# ---- addresses tenants enter ---------------------------------------------------------------------------

def _public_ip(ip) -> bool:
    from ...outbound import _public

    return _public(ip)


def public_https_url(raw, what: str, *, allow_private: bool) -> str:
    """A URL a tenant entered for the platform to call (TM-OAUTH-6): absolute https, no user info or
    fragment, and not a private, loopback, link-local or metadata address, by name or by what the
    name resolves to now. outbound checks the address again (and pins it) on every call, so a name
    re-pointed later is still refused."""
    url = str(raw or "").strip()
    try:
        u = urlsplit(url)
        _ = u.port  # a bad port raises
    except ValueError:
        raise errors.InvalidRequest(f"the {what} isn't a valid URL") from None
    schemes = ("https", "http") if allow_private else ("https",)
    if u.scheme not in schemes or not u.hostname or len(url) > 500:
        raise errors.InvalidRequest(f"the {what} must be an https:// address", next_step="For example https://idp.example.com.")
    if u.username or u.password or u.fragment:
        raise errors.InvalidRequest(f"the {what} can't carry credentials or a fragment")
    if allow_private:
        return url.rstrip("/") if not u.query else url
    host = u.hostname.lower().rstrip(".")
    refused = errors.InvalidRequest(f"the {what} must be a public address",
                                    next_step="Strata calls it from the internet: private, loopback, link-local and "
                                              "cloud metadata addresses are refused.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not _public_ip(ip):
            raise refused
    else:
        if host == "localhost" or host.endswith(PRIVATE_SUFFIXES) or "." not in host:
            raise refused
        try:
            infos = socket.getaddrinfo(host, u.port or 443, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            infos = []  # not resolvable now: outbound checks again on every call
        for info in infos:
            if not _public_ip(ipaddress.ip_address(info[4][0].split("%")[0])):
                raise refused
    return url.rstrip("/") if not u.query else url


def clean_config(slug: str, cfg: dict, *, allow_private: bool) -> dict:
    """The provider's non-secret fields, checked. Unknown keys are dropped."""
    cfg = cfg if isinstance(cfg, dict) else {}
    out: dict = {}
    if is_custom(slug):
        for f in CUSTOM_FIELDS:
            v = cfg.get(f.name, f.default)
            if f.kind == "bool":
                out[f.name] = bool(v) if v is not None else bool(f.default)
            elif v is not None and str(v).strip() != "":
                out[f.name] = str(v).strip()[:500]
        kind = out.get("type") or "oidc"
        if kind not in ("oidc", "oauth2"):
            raise errors.InvalidRequest("type must be oidc or oauth2")
        out["type"] = kind
        if not out.get("name"):
            raise errors.InvalidRequest("a custom provider needs a display name")
        out["name"] = out["name"][:60]
        if out.get("token_auth", "post") not in ("post", "basic"):
            raise errors.InvalidRequest("client authentication must be post or basic")
        needed = ("issuer",) if kind == "oidc" else ("authorization_url", "token_url", "userinfo_url")
        for k in needed:
            if not out.get(k):
                raise errors.InvalidRequest(f"a custom {'OIDC' if kind == 'oidc' else 'OAuth 2.0'} provider needs "
                                            f"its {k.replace('_', ' ')}")
        for k in ("issuer", "authorization_url", "token_url", "userinfo_url"):
            if out.get(k):
                out[k] = public_https_url(out[k], k.replace("_", " "), allow_private=allow_private)
        for k in ("issuer",) if kind == "oauth2" else ("authorization_url", "token_url", "userinfo_url"):
            out.pop(k, None)
        if out.get("scopes"):
            out["scopes"] = " ".join(clean_scopes(out["scopes"]))
        for k in CUSTOM_DEFAULTS:
            if out.get(k) and not re.match(r"^[A-Za-z0-9_:.\-]{1,100}$", out[k]):
                raise errors.InvalidRequest(f"{k} must be a claim name or a dotted path such as data.email")
        return out
    spec = SPECS[slug]
    for f in spec.fields:
        v = cfg.get(f.name)
        v = str(v).strip() if v is not None and str(v).strip() != "" else f.default
        if v is None or v == "":
            if f.required:
                raise errors.InvalidRequest(f"{spec.name} needs the {f.label}")
            continue
        out[f.name] = str(v)[:500]
    if slug == "azure" and not TENANT.match(out.get("tenant", "common")):
        raise errors.InvalidRequest("the tenant must be common, organizations, consumers, a tenant ID or a domain")
    if slug == "apple":
        for k in ("team_id", "key_id"):
            if not APPLE_ID.match(out.get(k, "")):
                raise errors.InvalidRequest(f"the Apple {k.replace('_', ' ')} is 10 letters and digits")
    if slug == "gitlab":
        out["url"] = public_https_url(out.get("url") or "https://gitlab.com", "GitLab URL", allow_private=allow_private)
    if slug == "keycloak":
        out["realm_url"] = public_https_url(out["realm_url"], "realm URL", allow_private=allow_private)
        if "/realms/" not in urlsplit(out["realm_url"]).path:
            raise errors.InvalidRequest("the realm URL looks like https://<host>/realms/<realm>")
    return out


def clean_scopes(raw) -> list[str]:
    parts = [p for p in re.split(r"[\s,]+", str(raw or "")) if p][:30]
    for p in parts:
        if not SCOPE.match(p):
            raise errors.InvalidRequest(f"{p[:40]!r} isn't a valid scope")
    return parts


# ---- resolved endpoints ------------------------------------------------------------------------------

@dataclass
class Resolved:
    slug: str
    name: str
    protocol: str
    authorize_url: str
    token_url: str
    userinfo_url: str | None
    jwks_uri: str | None
    issuer_ok: object
    scopes: str
    token_auth: str
    pkce: bool
    nonce: bool
    profile: str
    response_mode: str | None
    extra_params: dict
    passthrough: tuple
    mapping: dict
    issuer: str | None = None


def _exact(issuer: str):
    want = issuer.rstrip("/")
    return lambda iss, claims: iss.rstrip("/") == want


def resolve(slug: str, cfg: dict, *, allow_private: bool) -> Resolved:
    """The provider's endpoints for this project's configuration (discovery fetched as needed)."""
    from . import jose

    if is_custom(slug):
        kind = cfg.get("type") or "oidc"
        mapping = {k: cfg.get(k) or v for k, v in CUSTOM_DEFAULTS.items()}
        common = dict(slug=slug, name=cfg.get("name") or slug[7:], scopes=cfg.get("scopes") or (
            "openid email profile" if kind == "oidc" else ""), token_auth=cfg.get("token_auth") or "post",
            pkce=bool(cfg.get("pkce", True)), nonce=kind == "oidc", response_mode=None, extra_params={},
            passthrough=(), mapping=mapping)
        if kind == "oidc":
            doc = jose.discover(cfg["issuer"], allow_private=allow_private)
            return Resolved(protocol="oidc", authorize_url=doc["authorization_endpoint"],
                            token_url=doc["token_endpoint"], userinfo_url=doc.get("userinfo_endpoint"),
                            jwks_uri=doc["jwks_uri"], issuer_ok=_exact(cfg["issuer"]), profile="custom",
                            issuer=cfg["issuer"].rstrip("/"), **common)
        return Resolved(protocol="oauth2", authorize_url=cfg["authorization_url"], token_url=cfg["token_url"],
                        userinfo_url=cfg["userinfo_url"], jwks_uri=None, issuer_ok=None, profile="custom", **common)
    spec = SPECS[slug]
    base = dict(slug=slug, name=spec.name, protocol=spec.protocol, scopes=spec.scopes, token_auth=spec.token_auth,
                pkce=spec.pkce, nonce=spec.nonce and spec.protocol == "oidc", profile=spec.profile,
                response_mode=spec.response_mode, extra_params=dict(spec.extra_params), passthrough=spec.passthrough,
                mapping={})
    if spec.discovery:
        issuer = (cfg.get("url") or "https://gitlab.com") if slug == "gitlab" else cfg["realm_url"]
        doc = jose.discover(issuer, allow_private=allow_private)
        return Resolved(authorize_url=doc["authorization_endpoint"], token_url=doc["token_endpoint"],
                        userinfo_url=doc.get("userinfo_endpoint"), jwks_uri=doc["jwks_uri"], issuer_ok=_exact(issuer),
                        issuer=issuer.rstrip("/"), **base)
    if slug == "azure":
        tenant = cfg.get("tenant") or "common"
        t = quote(tenant, safe="")
        if GUID.match(tenant):
            ok = _exact(f"https://login.microsoftonline.com/{tenant.lower()}/v2.0")
        else:
            # Multi-tenant endpoints (and a tenant named by domain) issue tokens naming the user's
            # own tenant: the issuer must be Microsoft's, for exactly the tenant the token is for.
            def ok(iss, claims):
                tid = str(claims.get("tid") or "")
                return bool(GUID.match(tid)) and iss == f"https://login.microsoftonline.com/{tid}/v2.0"
        return Resolved(authorize_url=spec.authorize_url.format(tenant=t), token_url=spec.token_url.format(tenant=t),
                        userinfo_url=None, jwks_uri=spec.jwks_uri.format(tenant=t), issuer_ok=ok, **base)
    ok = None
    if spec.issuer:
        ok = _exact(spec.issuer)
        if slug == "google":
            ok = lambda iss, claims: iss in ("https://accounts.google.com", "accounts.google.com")  # noqa: E731
    return Resolved(authorize_url=spec.authorize_url, token_url=spec.token_url, userinfo_url=spec.userinfo_url or None,
                    jwks_uri=spec.jwks_uri or None, issuer_ok=ok, issuer=spec.issuer or None, **base)


# ---- profiles ----------------------------------------------------------------------------------------

@dataclass
class Profile:
    subject: str
    email: str | None
    email_verified: bool
    name: str | None = None
    avatar: str | None = None
    extra: dict = field(default_factory=dict)


def path(obj, p: str):
    """A dotted claim path (`data.email`, `images.0.url`)."""
    cur = obj
    for part in p.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _truthy(v) -> bool:
    return v is True or (isinstance(v, str) and v.lower() == "true") or (isinstance(v, int) and not isinstance(
        v, bool) and v == 1)


def _s(v, n=500) -> str | None:
    return str(v)[:n] if v not in (None, "") and not isinstance(v, (dict, list)) else None


def _email(v) -> str | None:
    e = _s(v, 320)
    return e.strip().lower() if e and re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", e.strip()) else None


class Reader:
    """What a profile function can see: the token response, the validated ID-token claims, the
    callback's form (Apple's `user`), and GET with the access token."""

    def __init__(self, r: Resolved, token: dict, claims: dict | None, form: dict, get, client_id: str):
        self.r, self.token, self.claims, self.form, self._get, self.client_id = r, token, claims, form, get, client_id

    def get(self, url: str, headers: dict | None = None):
        return self._get(url, headers or {})


def _need(sub) -> str:
    s = _s(sub, 255)
    if not s:
        raise ValueError("the provider didn't say who the user is")
    return s


def p_oidc(rd: Reader) -> Profile:
    c = dict(rd.claims or {})
    if not _email(c.get("email")) and rd.r.userinfo_url:
        info = rd.get(rd.r.userinfo_url)
        if isinstance(info, dict) and info.get("sub") == c.get("sub"):  # OIDC Core 5.3.2
            c = {**info, **c, "email": info.get("email"), "email_verified": info.get("email_verified")}
    name = c.get("name") or " ".join(x for x in (c.get("given_name"), c.get("family_name")) if x) or None
    return Profile(_need(c.get("sub")), _email(c.get("email")), _truthy(c.get("email_verified")), _s(name),
                   _s(c.get("picture")))


def p_azure(rd: Reader) -> Profile:
    c = rd.claims or {}
    # Microsoft's `email` claim is whatever the directory holds; it is vouched for only with xms_edov.
    p = Profile(_need(c.get("oid") or c.get("sub")), _email(c.get("email")),
                _truthy(c.get("xms_edov")) or _truthy(c.get("email_verified")), _s(c.get("name")))
    p.extra = {"tid": _s(c.get("tid"), 64)}
    return p


def p_apple(rd: Reader) -> Profile:
    c = rd.claims or {}
    name = None
    import json

    try:
        u = json.loads(rd.form.get("user") or "null")  # sent on the first sign-in only
        n = (u or {}).get("name") or {}
        name = " ".join(x for x in (n.get("firstName"), n.get("lastName")) if isinstance(x, str) and x) or None
    except (ValueError, AttributeError):
        name = None
    p = Profile(_need(c.get("sub")), _email(c.get("email")), _truthy(c.get("email_verified")), _s(name))
    p.extra = {"is_private_email": _truthy(c.get("is_private_email"))}
    return p


def p_github(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    emails = rd.get("https://api.github.com/user/emails")
    primary = next((e for e in emails if isinstance(e, dict) and e.get("primary") and e.get("verified")), None) \
        if isinstance(emails, list) else None
    p = Profile(_need(u.get("id")), _email(primary.get("email")) if primary else None, bool(primary),
                _s(u.get("name") or u.get("login")), _s(u.get("avatar_url")))
    p.extra = {"user_name": _s(u.get("login"), 100)}
    return p


def p_facebook(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    return Profile(_need(u.get("id")), _email(u.get("email")), bool(_email(u.get("email"))), _s(u.get("name")),
                   _s(path(u, "picture.data.url")))


def p_twitter(rd: Reader) -> Profile:
    d = (rd.get(rd.r.userinfo_url) or {}).get("data") or {}
    p = Profile(_need(d.get("id")), _email(d.get("confirmed_email")), bool(_email(d.get("confirmed_email"))),
                _s(d.get("name")), _s(d.get("profile_image_url")))
    p.extra = {"user_name": _s(d.get("username"), 100)}
    return p


def p_bitbucket(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    emails = (rd.get("https://api.bitbucket.org/2.0/user/emails") or {}).get("values") or []
    primary = next((e for e in emails if isinstance(e, dict) and e.get("is_primary") and e.get("is_confirmed")), None)
    return Profile(_need(u.get("uuid") or u.get("account_id")), _email(primary.get("email")) if primary else None,
                   bool(primary), _s(u.get("display_name")), _s(path(u, "links.avatar.href")))


def p_discord(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    uid = _need(u.get("id"))
    avatar = f"https://cdn.discordapp.com/avatars/{quote(uid)}/{quote(str(u['avatar']))}.png" \
        if isinstance(u.get("avatar"), str) and re.match(r"^[A-Za-z0-9_]{1,64}$", u["avatar"]) else None
    return Profile(uid, _email(u.get("email")), u.get("verified") is True, _s(u.get("global_name") or u.get("username")),
                   avatar)


def p_figma(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    return Profile(_need(u.get("id")), _email(u.get("email")), bool(_email(u.get("email"))), _s(u.get("handle")),
                   _s(u.get("img_url")))


def p_kakao(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    a = u.get("kakao_account") or {}
    ok = a.get("is_email_verified") is True and a.get("is_email_valid") is True
    return Profile(_need(u.get("id")), _email(a.get("email")), ok, _s(path(a, "profile.nickname")),
                   _s(path(a, "profile.profile_image_url")))


def p_notion(rd: Reader) -> Profile:
    u = path(rd.token, "owner.user") or {}
    if not u.get("id"):
        u = path(rd.get("https://api.notion.com/v1/users/me", {"Notion-Version": "2022-06-28"}) or {}, "bot.owner.user") or {}
    e = _email(path(u, "person.email"))
    return Profile(_need(u.get("id")), e, bool(e), _s(u.get("name")), _s(u.get("avatar_url")))


def p_spotify(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    return Profile(_need(u.get("id")), _email(u.get("email")), False, _s(u.get("display_name")),
                   _s(path(u, "images.0.url")))


def p_twitch(rd: Reader) -> Profile:
    d = ((rd.get(rd.r.userinfo_url, {"Client-Id": rd.client_id}) or {}).get("data") or [{}])[0]
    e = _email(d.get("email"))
    return Profile(_need(d.get("id")), e, bool(e), _s(d.get("display_name") or d.get("login")),
                   _s(d.get("profile_image_url")))


def p_workos(rd: Reader) -> Profile:
    u = rd.token.get("profile") or {}
    e = _email(u.get("email"))
    name = " ".join(x for x in (u.get("first_name"), u.get("last_name")) if isinstance(x, str) and x) or None
    p = Profile(_need(u.get("id")), e, bool(e), _s(name))
    p.extra = {"organization_id": _s(u.get("organization_id"), 100), "connection_id": _s(u.get("connection_id"), 100)}
    return p


def p_zoom(rd: Reader) -> Profile:
    u = rd.get(rd.r.userinfo_url) or {}
    name = " ".join(x for x in (u.get("first_name"), u.get("last_name")) if isinstance(x, str) and x) or None
    return Profile(_need(u.get("id")), _email(u.get("email")), _truthy(u.get("verified")), _s(name),
                   _s(u.get("pic_url")))


def p_custom(rd: Reader) -> Profile:
    m = rd.r.mapping
    data: dict = {}
    if rd.r.protocol == "oidc":
        data = dict(rd.claims or {})
        if rd.r.userinfo_url and not _email(path(data, m["map_email"])):
            info = rd.get(rd.r.userinfo_url)
            if isinstance(info, dict) and info.get("sub") == data.get("sub"):
                data = {**info, **data}
                for k in ("map_email", "map_email_verified"):
                    if path(info, m[k]) is not None:
                        data[m[k].split(".")[0]] = info.get(m[k].split(".")[0])
    else:
        info = rd.get(rd.r.userinfo_url)
        data = info if isinstance(info, dict) else {}
    sub = path(data, m["map_subject"])
    if sub is None and m["map_subject"] == "sub":
        sub = data.get("id")  # plain OAuth 2.0 APIs usually call it id
    avatar = path(data, m["map_avatar"]) or (data.get("avatar_url") if m["map_avatar"] == "picture" else None)
    return Profile(_need(sub), _email(path(data, m["map_email"])), _truthy(path(data, m["map_email_verified"])),
                   _s(path(data, m["map_name"])), _s(avatar))


PROFILES = {"oidc": p_oidc, "azure": p_azure, "apple": p_apple, "github": p_github, "facebook": p_facebook,
            "twitter": p_twitter, "bitbucket": p_bitbucket, "discord": p_discord, "figma": p_figma, "kakao": p_kakao,
            "notion": p_notion, "spotify": p_spotify, "twitch": p_twitch, "workos": p_workos, "zoom": p_zoom,
            "custom": p_custom}


def catalog() -> list[dict]:
    """The console's view of the built-in providers: names, fields and setup help."""
    return [{"provider": s.slug, "name": s.name, "protocol": s.protocol, "scopes": s.scopes, "console": s.console,
             "steps": s.steps, "client_id_label": s.client_id_label, "secret_label": s.secret_label,
             "secret_help": s.secret_help, "secret_multiline": s.slug == "apple",
             "fields": [_field_view(f) for f in s.fields]} for s in SPECS.values()]


def custom_catalog() -> dict:
    return {"fields": [_field_view(f) for f in CUSTOM_FIELDS],
            "steps": "Register Strata as an OAuth 2.0 / OpenID Connect client (a confidential web application) at "
                     "your provider, with the Callback URL below as the redirect URI. Every URL must be a public "
                     "https address."}


def _field_view(f: Field) -> dict:
    return {"name": f.name, "label": f.label, "help": f.help, "required": f.required, "kind": f.kind,
            "options": [list(o) for o in f.options], "default": f.default, "placeholder": f.placeholder}
