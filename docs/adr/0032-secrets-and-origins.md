# ADR-0032: A credential never leaves the origin it belongs to

- Status: Accepted (2026-12-05)
- Date: 2026-11-28

## Context

The sources carry credentials: an NVD API key from `sources.nvd.api_key_file`,
and the credentials a URL or an environment proxy states by itself
(`Authorization`, `Proxy-Authorization`, URL user and password). Until
1.4.0 the HTTP client followed redirects the same way for every request.
reqwest drops `Authorization` on a host change, and `Proxy-Authorization`
too, but rebuilds each hop from the first request: a second redirect, on the
server the first redirect reached, carried them again. The NVD key was sent
with every request the client made, so a mirror named in `sources.nvd.url`
received it, and a redirect could take any of the secrets to a server the
answer did not come from. The audit found this on 2026-11-27.

## Options

1. Follow no redirect on any request. Simple, and it breaks the sources that
   answer with one, among them data mirrors that move for good reason.
2. Decide per request. A request that carries a secret is pinned to the
   origin it was built for; the others follow as before.
3. Drop the secret header on a host change and keep following. reqwest
   already does, and it is not enough: the second redirect carries the
   header again, and the origin a credential belongs to is not the host of
   the hop before it, it is the origin of the first URL.

## Decision

Option 2.

- A request that carries a secret goes through a transport of its own that
  follows redirects within the scheme, host and port of its URL only, and
  fails otherwise (an explicit `Refused` error: "a redirect to another origin
  was not followed: the request carries a secret"). The choice is opaque to
  the analysis: the transport is picked inside the client and the client is
  carried by value.
- The NVD key is sent to the origin `services.nvd.nist.gov` alone. A mirror
  named in `sources.nvd.url` never receives it, and a `--flatpak` run against
  one warns that the key is not sent.
- Secrets are redacted where they could reach a person or a store: `config
  show`, error messages, logs and errors name them `"<redacted>"`, the cache
  and the offline database built from a configuration keep none, and a
  subprocess never receives one on its command line or environment.
- A request without a secret follows redirects as before.

## Consequences

- The audit finding of 2026-11-27 is closed: the credential leaks of 1.3.0
  and 1.3.1 (an API key to a mirror, a bearer token through two redirects)
  cannot happen again, and their release notes warn users to rotate the
  credentials they may have exposed.
- A mirror that answers with a redirect to the real NVD is not usable with a
  key: the run fails loudly instead of leaking. Without a key it works.
