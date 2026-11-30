"""Static decoy sites served by the web honeypot.

Every page is rendered once at start-up from constants and the operator-set site name;
nothing an attacker sends is ever reflected into a response.  Routing is a plain lookup
on the request path (no file system access, no templating at request time), and any path
a decoy does not know gets its main page with ``200 OK``, like the original catch-all.

Decoys (WEB_DECOY / Settings page):
  apache     Apache2 Ubuntu default page (or HTTP_RESPONSE_FILE)
  wordpress  fresh WordPress install: front page, wp-login.php, xmlrpc.php, REST API
  portal     customer portal sign-in (with password reset)
  admin      administration console login
"""
from __future__ import annotations

import html
import json
import secrets
from dataclasses import dataclass, field

DECOYS = ("apache", "wordpress", "portal", "admin")
DECOY_LABELS = {
    "apache": "Apache default page",
    "wordpress": "WordPress site",
    "portal": "Customer portal login",
    "admin": "Admin console login",
}

HTML = "text/html; charset=UTF-8"


@dataclass
class Page:
    body: bytes
    status: int = 200
    ctype: str = HTML
    headers: list[tuple[str, str]] = field(default_factory=list)
    session_cookie: str = ""  # name of a cookie to set with a fresh random value


APACHE_DEFAULT = b"""<!DOCTYPE html>
<html><head><title>Apache2 Ubuntu Default Page: It works</title></head>
<body><h1>It works!</h1>
<p>This is the default welcome page used to test the correct operation of the
Apache2 server after installation on Ubuntu systems.</p></body></html>
"""

# ---------------------------------------------------------------- WordPress
WP_VERSION = "6.8.3"
WP_THEME = "twentytwentyfive"

WP_FRONT = """<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name='robots' content='max-image-preview:large'>
<title>{site}</title>
<link rel="alternate" type="application/rss+xml" title="{site} &raquo; Feed" href="/feed/">
<link rel='stylesheet' id='wp-block-library-css' href='/wp-includes/css/dist/block-library/style.min.css?ver={ver}' media='all'>
<link rel='stylesheet' id='twentytwentyfive-style-css' href='/wp-content/themes/{theme}/style.css?ver=1.3' media='all'>
<link rel="https://api.w.org/" href="/wp-json/">
<link rel="EditURI" type="application/rsd+xml" title="RSD" href="/xmlrpc.php?rsd">
<meta name="generator" content="WordPress {ver}">
<style>
body{{margin:0;background:#fff;color:#111;font-family:Manrope,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:18px;line-height:1.6}}
a{{color:#111}}
.wp-site-blocks{{max-width:1340px;margin:0 auto;padding:0 50px}}
header.wp-block-template-part{{display:flex;justify-content:space-between;align-items:center;padding:28px 0}}
.wp-block-site-title a{{font-weight:600;text-decoration:none;font-size:20px}}
nav a{{margin-left:28px;text-decoration:none;font-size:16px}}
main{{max-width:645px;margin:60px auto 120px}}
.wp-block-post{{border-bottom:1px solid #eee;padding:40px 0}}
.wp-block-post-title{{font-size:46px;font-weight:400;letter-spacing:-0.02em;line-height:1.15;margin:0 0 14px}}
.wp-block-post-title a{{text-decoration:none}}
.wp-block-post-date{{color:#686868;font-size:15px}}
footer{{border-top:1px solid #eee;padding:60px 0;display:flex;justify-content:space-between;font-size:15px;color:#686868}}
footer h2{{font-size:28px;font-weight:400;color:#111;margin:0 0 8px}}
</style>
</head>
<body class="home blog wp-embed-responsive">
<div class="wp-site-blocks">
<header class="wp-block-template-part">
  <p class="wp-block-site-title"><a href="/" rel="home">{site}</a></p>
  <nav class="wp-block-navigation" aria-label="Main"><a href="/sample-page/">Sample Page</a></nav>
</header>
<main class="wp-block-group">
  <h1 class="screen-reader-text" style="position:absolute;left:-9999px">Blog</h1>
  <ul class="wp-block-post-template" style="list-style:none;margin:0;padding:0">
  <li class="wp-block-post post-1 post type-post status-publish format-standard hentry category-uncategorized">
    <h2 class="wp-block-post-title"><a href="/?p=1">Hello world!</a></h2>
    <div class="wp-block-post-content"><p>Welcome to WordPress. This is your first post. Edit or delete it, then start writing!</p></div>
    <div class="wp-block-post-date"><time datetime="{date}T09:41:12+00:00">{date_human}</time></div>
  </li>
  </ul>
</main>
<footer class="wp-block-template-part">
  <div><h2>{site}</h2><p>Designed with <a href="https://wordpress.org" rel="nofollow">WordPress</a></p></div>
  <div><a href="/sample-page/">Sample Page</a><br><a href="/wp-login.php">Log in</a></div>
</footer>
</div>
<script src="/wp-includes/js/wp-emoji-release.min.js?ver={ver}" defer></script>
</body>
</html>
"""

WP_LOGIN = """<!DOCTYPE html>
<html lang="en-US">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
<title>Log In &lsaquo; {site} &#8212; WordPress</title>
<meta name='robots' content='max-image-preview:large, noindex, noarchive'>
<link rel='stylesheet' id='login-css' href='/wp-admin/css/login.min.css?ver={ver}' media='all'>
<meta name='referrer' content='strict-origin-when-cross-origin'>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
html,body{{height:100%}}
body.login{{background:#f0f0f1;min-width:0;color:#3c434a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,"Helvetica Neue",sans-serif;font-size:13px;line-height:1.4;margin:0}}
#login{{width:320px;padding:5% 0 0;margin:auto}}
.login h1 a{{background:#3c434a;-webkit-mask:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 80 80'%3E%3Ccircle cx='40' cy='40' r='38' fill='none' stroke='black' stroke-width='5'/%3E%3Cpath d='M14 26l14 38 9-26-5-12h-4v-4h22v4h-6l13 37 6-19c3-9-1-14-4-18v-4H14z' fill='black'/%3E%3C/svg%3E") center/84px no-repeat;mask:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 80 80'%3E%3Ccircle cx='40' cy='40' r='38' fill='none' stroke='black' stroke-width='5'/%3E%3Cpath d='M14 26l14 38 9-26-5-12h-4v-4h22v4h-6l13 37 6-19c3-9-1-14-4-18v-4H14z' fill='black'/%3E%3C/svg%3E") center/84px no-repeat;width:84px;height:84px;display:block;margin:0 auto 25px;text-indent:-9999px;overflow:hidden}}
.login form{{margin-top:20px;padding:26px 24px 34px;background:#fff;border:1px solid #c3c4c7;box-shadow:0 1px 3px rgba(0,0,0,.04)}}
.login label{{font-size:14px;line-height:1.5;display:inline-block;margin-bottom:3px}}
.login input[type=text],.login input[type=password]{{font-size:24px;line-height:1.33;width:100%;border:1px solid #8c8f94;border-radius:4px;padding:3px 5px;margin:0 6px 16px 0;min-height:40px;box-sizing:border-box;background:#fff}}
.login .forgetmenot{{float:left;margin-top:8px}}
.login .submit{{text-align:right}}
.button-primary{{background:#2271b1;border:1px solid #2271b1;color:#fff;border-radius:3px;padding:0 12px;min-height:32px;font-size:13px;cursor:pointer}}
.login #nav,.login #backtoblog{{font-size:13px;padding:0 24px;margin:24px 0 0}}
.login #nav a,.login #backtoblog a{{color:#50575e;text-decoration:none}}
.notice-error{{border-left:4px solid #d63638;background:#fff;padding:12px;margin:20px 0 0;box-shadow:0 1px 1px rgba(0,0,0,.04)}}
.language-switcher{{text-align:center;margin-top:24px;color:#50575e}}
</style>
</head>
<body class="login no-js login-action-login wp-core-ui locale-en-us">
<div id="login">
<h1 class="wp-login-logo"><a href="https://wordpress.org/">Powered by WordPress</a></h1>
{error}
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Username or Email Address</label>
<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username" required></p>
<div class="user-pass-wrap"><label for="user_pass">Password</label>
<input type="password" name="pwd" id="user_pass" class="input password-input" value="" size="20" autocomplete="current-password" spellcheck="false" required></div>
<p class="forgetmenot"><input name="rememberme" type="checkbox" id="rememberme" value="forever"> <label for="rememberme">Remember Me</label></p>
<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In">
<input type="hidden" name="redirect_to" value="/wp-admin/"><input type="hidden" name="testcookie" value="1"></p>
</form>
<p id="nav"><a href="/wp-login.php?action=lostpassword">Lost your password?</a></p>
<p id="backtoblog"><a href="/">&larr; Go to {site}</a></p>
</div>
<div class="language-switcher">English (United States)</div>
</body>
</html>
"""

WP_LOGIN_ERROR = ('<div id="login_error" class="notice notice-error"><p><strong>Error:</strong> '
                  'The username or password you entered is incorrect. '
                  '<a href="/wp-login.php?action=lostpassword">Lost your password?</a></p></div>')

WP_XMLRPC_FAULT = b"""<?xml version="1.0" encoding="UTF-8"?>
<methodResponse>
  <fault>
    <value>
      <struct>
        <member><name>faultCode</name><value><int>403</int></value></member>
        <member><name>faultString</name><value><string>Incorrect username or password.</string></value></member>
      </struct>
    </value>
  </fault>
</methodResponse>
"""

# --------------------------------------------------------- customer portal
PORTAL = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{title} | {site} Customer Portal</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#0f172a;background:#f8fafc}}
.brand{{flex:1.1;background:linear-gradient(150deg,#0b3b66 0%,#0e5fa8 55%,#1aa0c8 100%);color:#fff;padding:56px 64px;display:flex;flex-direction:column;justify-content:space-between;position:relative;overflow:hidden}}
.brand:after{{content:"";position:absolute;right:-160px;bottom:-160px;width:520px;height:520px;border-radius:50%;background:rgba(255,255,255,.07)}}
.logo{{display:flex;align-items:center;gap:12px;font-weight:700;font-size:20px;letter-spacing:.01em}}
.mark{{width:36px;height:36px;border-radius:9px;background:#fff;color:#0e5fa8;display:grid;place-items:center;font-weight:800}}
.brand h2{{font-size:38px;line-height:1.15;font-weight:700;margin:0 0 16px;max-width:460px}}
.brand p{{font-size:17px;line-height:1.6;opacity:.85;max-width:440px;margin:0}}
.brand ul{{list-style:none;padding:0;margin:28px 0 0;font-size:15px;opacity:.9}}
.brand li{{margin:10px 0}} .brand li:before{{content:"\\2713";margin-right:10px;color:#7dd3fc}}
.brand small{{opacity:.7;font-size:13px;position:relative;z-index:1}}
.panel{{flex:1;display:flex;align-items:center;justify-content:center;padding:40px 24px}}
.card{{width:100%;max-width:400px}}
.card h1{{font-size:26px;margin:0 0 6px}}
.sub{{color:#64748b;margin:0 0 28px;font-size:15px}}
label{{display:block;font-size:14px;font-weight:600;margin:0 0 6px}}
input[type=email],input[type=password],input[type=text]{{width:100%;padding:12px 14px;border:1px solid #cbd5e1;border-radius:10px;font-size:15px;margin-bottom:18px;background:#fff;outline:none}}
input:focus{{border-color:#0e5fa8;box-shadow:0 0 0 3px rgba(14,95,168,.15)}}
.row{{display:flex;justify-content:space-between;align-items:center;font-size:14px;margin:-4px 0 22px}}
.row a,.foot a{{color:#0e5fa8;text-decoration:none;font-weight:600}}
button{{width:100%;padding:13px;border:0;border-radius:10px;background:#0e5fa8;color:#fff;font-size:15px;font-weight:600;cursor:pointer}}
button:hover{{background:#0b4f8c}}
.sso{{background:#fff;color:#0f172a;border:1px solid #cbd5e1;margin-top:12px}}
.divider{{display:flex;align-items:center;gap:12px;color:#94a3b8;font-size:13px;margin:22px 0 10px}}
.divider:before,.divider:after{{content:"";flex:1;height:1px;background:#e2e8f0}}
.alert{{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:12px 14px;border-radius:10px;font-size:14px;margin-bottom:20px}}
.info{{background:#f0f9ff;border:1px solid #bae6fd;color:#075985;padding:12px 14px;border-radius:10px;font-size:14px;margin-bottom:20px}}
.foot{{margin-top:28px;font-size:13px;color:#64748b;text-align:center}}
@media (max-width:860px){{.brand{{display:none}}}}
</style>
</head>
<body>
<aside class="brand">
  <div class="logo"><span class="mark">{initial}</span>{site}</div>
  <div><h2>Everything for your account, in one place.</h2>
    <p>Manage subscriptions, download invoices, track support tickets and control who on your team has access.</p>
    <ul><li>Billing and invoices</li><li>Service status and usage reports</li><li>24/7 support tickets</li></ul></div>
  <small>&copy; {year} {site}. All rights reserved.</small>
</aside>
<main class="panel"><div class="card">
{content}
<p class="foot">Need help? <a href="/support">Contact support</a> &middot; <a href="/privacy">Privacy</a> &middot; <a href="/terms">Terms</a></p>
</div></main>
</body>
</html>
"""

PORTAL_LOGIN = """<h1>Sign in</h1>
<p class="sub">Welcome back. Please enter your account details.</p>
{error}
<form method="post" action="/login" autocomplete="on">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <label for="email">Email address</label>
  <input type="email" id="email" name="email" placeholder="you@company.com" autocomplete="username" required>
  <label for="password">Password</label>
  <input type="password" id="password" name="password" placeholder="&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;" autocomplete="current-password" required>
  <div class="row"><label style="font-weight:400;margin:0"><input type="checkbox" name="remember" value="1"> Keep me signed in</label>
    <a href="/password/reset">Forgot password?</a></div>
  <button type="submit">Sign in</button>
</form>
<div class="divider">or</div>
<form method="get" action="/sso/login"><button type="submit" class="sso">Sign in with single sign-on (SSO)</button></form>
<p class="foot" style="margin-top:22px">Don&rsquo;t have an account? <a href="/register">Request access</a></p>"""

PORTAL_LOGIN_ERROR = '<div class="alert" role="alert">The email address or password is incorrect. Please try again.</div>'

PORTAL_RESET = """<h1>Reset your password</h1>
<p class="sub">Enter the email address on your account and we&rsquo;ll send you a link to reset your password.</p>
{error}
<form method="post" action="/password/reset">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <label for="email">Email address</label>
  <input type="email" id="email" name="email" placeholder="you@company.com" required>
  <button type="submit">Send reset link</button>
</form>
<p class="foot" style="margin-top:22px"><a href="/login">&larr; Back to sign in</a></p>"""

PORTAL_RESET_SENT = ('<div class="info" role="status">If an account exists for that address, '
                     'you will receive an email with a reset link within a few minutes.</div>')

# ------------------------------------------------------------- admin login
ADMIN = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Administration Console &mdash; Sign In</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f1419;background-image:radial-gradient(circle at 20% 10%,#1c2836 0,transparent 45%),radial-gradient(circle at 85% 90%,#18222e 0,transparent 40%);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#d6dde6}}
.box{{width:100%;max-width:380px;padding:0 20px}}
.head{{text-align:center;margin-bottom:26px}}
.shield{{width:52px;height:52px;margin:0 auto 14px;border-radius:14px;background:#1f6feb;display:grid;place-items:center}}
.head h1{{font-size:20px;font-weight:600;margin:0;color:#f0f4f8}}
.head p{{font-size:13px;color:#8b98a8;margin:6px 0 0}}
form{{background:#161d26;border:1px solid #2a3542;border-radius:12px;padding:26px 24px}}
label{{display:block;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#8b98a8;margin-bottom:6px}}
input[type=text],input[type=password]{{width:100%;padding:11px 12px;border-radius:8px;border:1px solid #303d4c;background:#0f1419;color:#f0f4f8;font-size:14px;margin-bottom:16px;outline:none}}
input:focus{{border-color:#1f6feb;box-shadow:0 0 0 3px rgba(31,111,235,.25)}}
button{{width:100%;padding:11px;border:0;border-radius:8px;background:#1f6feb;color:#fff;font-weight:600;font-size:14px;cursor:pointer;margin-top:4px}}
button:hover{{background:#1a5fd0}}
.err{{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);color:#ff9b95;border-radius:8px;padding:10px 12px;font-size:13px;margin-bottom:16px}}
.meta{{display:flex;justify-content:space-between;font-size:12px;color:#6b7888;margin-top:18px}}
.warn{{font-size:11px;color:#6b7888;text-align:center;margin-top:22px;line-height:1.5}}
</style>
</head>
<body>
<div class="box">
  <div class="head">
    <div class="shield"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6z"/><rect x="9" y="11" width="6" height="5" rx="1"/><path d="M10 11V9a2 2 0 014 0v2"/></svg></div>
    <h1>{site} Administration</h1>
    <p>Authorized personnel only</p>
  </div>
  <form method="post" action="/admin/login" autocomplete="off">
    {error}
    <input type="hidden" name="_token" value="{csrf}">
    <label for="username">Username</label>
    <input type="text" id="username" name="username" autocomplete="username" autofocus required>
    <label for="password">Password</label>
    <input type="password" id="password" name="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
    <div class="meta"><span>v4.12.3</span><span>{host}</span></div>
  </form>
  <p class="warn">All access is logged and monitored. Unauthorized use of this system is prohibited.</p>
</div>
</body>
</html>
"""

ADMIN_ERROR = '<div class="err" role="alert">Invalid username or password.</div>'


def _fmt(tpl: str, **kw) -> bytes:
    return tpl.format(**kw).encode("utf-8")


class DecoySite:
    """All pages of one decoy, rendered once.  ``lookup`` never touches attacker data."""

    def __init__(self, name: str, site_name: str, hostname: str, apache_body: bytes | None = None) -> None:
        import datetime as _dt
        self.name = name if name in DECOYS else "apache"
        site = html.escape(site_name, quote=True)
        host = html.escape(hostname, quote=True)
        today = _dt.date.today()
        posted = today - _dt.timedelta(days=97)
        csrf = secrets.token_hex(20)  # fixed per start; looks like a real token, is never checked
        ctx = dict(site=site, host=host, ver=WP_VERSION, theme=WP_THEME, year=today.year, csrf=csrf,
                   initial=site_name[:1].upper() if site_name[:1].isalnum() else "C",
                   date=posted.isoformat(), date_human=f"{posted.strftime('%B')} {posted.day}, {posted.year}")
        self.routes: dict[tuple[str, str], Page] = {}
        self.default: Page
        getattr(self, "_build_" + self.name)(ctx, apache_body)

    # ------------------------------------------------------------ builders
    def _build_apache(self, ctx, apache_body):
        self.default = Page(apache_body or APACHE_DEFAULT)

    def _build_wordpress(self, ctx, _):
        front = Page(_fmt(WP_FRONT, **ctx), headers=[("Link", '</wp-json/>; rel="https://api.w.org/"')])
        login = Page(_fmt(WP_LOGIN, error="", **ctx),
                     headers=[("Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly"),
                              ("X-Frame-Options", "SAMEORIGIN"), ("Cache-Control", "no-cache, must-revalidate, max-age=0, no-store, private")])
        failed = Page(_fmt(WP_LOGIN, error=WP_LOGIN_ERROR, **ctx), headers=login.headers)
        redirect = Page(b"", status=302, headers=[("Location", "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1")])
        api = {"name": html.unescape(ctx["site"]), "description": "", "url": "", "home": "", "gmt_offset": "0",
               "timezone_string": "", "namespaces": ["oembed/1.0", "wp/v2", "wp-site-health/v1"],
               "authentication": [], "routes": {}}
        users = [{"id": 1, "name": "admin", "url": "", "description": "", "link": "/author/admin/", "slug": "admin"}]
        js = "application/json; charset=UTF-8"
        self.default = front
        self.routes.update({
            ("GET", "/"): front,
            ("GET", "/wp-login.php"): login, ("POST", "/wp-login.php"): failed,
            ("GET", "/wp-admin"): redirect, ("GET", "/wp-admin/"): redirect,
            ("GET", "/xmlrpc.php"): Page(b"XML-RPC server accepts POST requests only.", ctype="text/plain; charset=UTF-8"),
            ("POST", "/xmlrpc.php"): Page(WP_XMLRPC_FAULT, ctype="text/xml; charset=UTF-8"),
            ("GET", "/wp-json"): Page(json.dumps(api).encode(), ctype=js),
            ("GET", "/wp-json/"): Page(json.dumps(api).encode(), ctype=js),
            ("GET", "/wp-json/wp/v2/users"): Page(json.dumps(users).encode(), ctype=js),
            ("GET", "/wp-json/wp/v2/users/"): Page(json.dumps(users).encode(), ctype=js),
            ("GET", "/robots.txt"): Page(b"User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n",
                                         ctype="text/plain; charset=utf-8"),
        })
        self.prefix_routes = [("/wp-admin/", redirect)]

    def _build_portal(self, ctx, _):
        def page(title, content):
            return _fmt(PORTAL, title=title, content=content.format(**ctx), **{k: v for k, v in ctx.items()})
        headers = [("X-Frame-Options", "DENY"), ("Cache-Control", "no-store"),
                   ("Referrer-Policy", "strict-origin-when-cross-origin")]
        login = Page(page("Sign in", PORTAL_LOGIN.replace("{error}", "")), headers=headers, session_cookie="portal_session")
        failed = Page(page("Sign in", PORTAL_LOGIN.replace("{error}", PORTAL_LOGIN_ERROR)), headers=headers,
                      session_cookie="portal_session")
        reset = Page(page("Reset password", PORTAL_RESET.replace("{error}", "")), headers=headers, session_cookie="portal_session")
        sent = Page(page("Reset password", PORTAL_RESET.replace("{error}", PORTAL_RESET_SENT)), headers=headers,
                    session_cookie="portal_session")
        unauthorized = Page(b'{"error":"unauthorized","message":"Authentication required"}', status=401,
                            ctype="application/json", headers=[("WWW-Authenticate", 'Bearer realm="api"')])
        self.default = login
        self.routes.update({
            ("POST", "/login"): failed, ("POST", "/"): failed,
            ("GET", "/password/reset"): reset, ("POST", "/password/reset"): sent,
            ("GET", "/robots.txt"): Page(b"User-agent: *\nDisallow: /\n", ctype="text/plain; charset=utf-8"),
        })
        self.prefix_routes = [("/api/", unauthorized)]
        self.post_default = failed

    def _build_admin(self, ctx, _):
        headers = [("X-Frame-Options", "DENY"), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")]
        login = Page(_fmt(ADMIN, error="", **ctx), headers=headers, session_cookie="ADMINSESSID")
        failed = Page(_fmt(ADMIN, error=ADMIN_ERROR, **ctx), headers=headers, session_cookie="ADMINSESSID")
        self.default = login
        self.routes[("GET", "/robots.txt")] = Page(b"User-agent: *\nDisallow: /\n", ctype="text/plain; charset=utf-8")
        self.post_default = failed

    # -------------------------------------------------------------- lookup
    prefix_routes: list = []
    post_default: Page | None = None

    def lookup(self, method: str, path: str) -> Page:
        m = "GET" if method == "HEAD" else method
        page = self.routes.get((m, path))
        if page is not None:
            return page
        for prefix, p in self.prefix_routes:
            if path.startswith(prefix):
                return p
        if self.name != "apache":
            low = path.lower()
            if low.endswith(".css"):
                return _CSS
            if low.endswith(".js"):
                return _JS
        if m == "POST" and self.post_default is not None:
            return self.post_default
        return self.default


_CSS = Page(b"/* */\n", ctype="text/css")
_JS = Page(b"/* */\n", ctype="application/javascript")
