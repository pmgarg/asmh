"""Web hosts where anyone can publish (FR-RS-04; C09.15).

A catalogue entry gives a domain AND its subdomains the quality of one organisation. On a shared host a stranger's page would
then count as that organisation's primary source, so such a host (or a parent of one) is never an entry. The list is closed and
cannot be complete: the owner still decides every entry, this only refuses the known mistakes."""
from __future__ import annotations

# each subdomain is another customer's: one customer's own subdomain can be an entry, the provider's domain cannot
PROVIDERS = frozenset("""
    github.io gitlab.io bitbucket.io pages.dev workers.dev r2.dev netlify.app vercel.app now.sh web.app firebaseapp.com herokuapp.com
    onrender.com fly.dev azurewebsites.net azurestaticapps.net cloudapp.net blob.core.windows.net cloudfront.net amazonaws.com appspot.com
    run.app withgoogle.com blogspot.com wordpress.com readthedocs.io readthedocs-hosted.com neocities.org surge.sh glitch.me repl.co
    replit.app replit.dev ngrok.io ngrok.app ngrok-free.app trycloudflare.com sourceforge.io notion.site substack.com tumblr.com
    weebly.com wixsite.com gitbook.io hashnode.dev deno.dev hf.space streamlit.app squarespace.com myshopify.com
""".split())
# each path is another person's: such a host can only be allowed as an UNVERIFIED source (extra_allow)
BY_PATH = frozenset("""
    github.com gist.github.com raw.githubusercontent.com objects.githubusercontent.com gitlab.com bitbucket.org codeberg.org sr.ht
    sourceforge.net pastebin.com huggingface.co medium.com dev.to docs.google.com drive.google.com sites.google.com
    storage.googleapis.com s3.amazonaws.com reddit.com stackoverflow.com wikipedia.org scribd.com dropbox.com dropboxusercontent.com
""".split())
# hosts of BY_PATH whose subdomains are other people's too (docs.github.com is GitHub's own; team.medium.com is anyone's)
COMMUNITY = frozenset("medium.com sourceforge.net wikipedia.org reddit.com githubusercontent.com dropboxusercontent.com scribd.com".split())
SECOND_LEVEL = frozenset("ac co com edu gob gov go ne net nom or org".split())        # co.uk, com.au, go.jp, ...


def shared_provider(host: str) -> str | None:
    """Why allowing `host` with its subdomains opens every customer of a provider, or a whole registry (None: no known reason)."""
    labels = host.split(".")
    if len(labels) == 1 or (len(labels) == 2 and len(labels[1]) == 2 and labels[0] in SECOND_LEVEL):
        return f"{host} is a registry's suffix, not the domain of one organisation"
    below = sorted(p for p in PROVIDERS if p == host or p.endswith("." + host))
    return f"every customer of {below[0]} publishes below {host}: name the one subdomain" if below else None


def shared_domain(host: str) -> str | None:
    """Why `host` with its subdomains is not one organisation's, so it cannot carry an organisation's quality."""
    if why := shared_provider(host):
        return why
    at = sorted(p for p in BY_PATH if p == host or p.endswith("." + host))
    at = at or sorted(p for p in COMMUNITY if host.endswith("." + p))
    return (f"anyone can publish at {at[0]}: it cannot carry the quality of one organisation. Name the organisation's own domain, or "
            "allow the host as an UNVERIFIED source (extra_allow)") if at else None


__all__ = ["shared_domain", "shared_provider"]
