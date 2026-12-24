# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, a breaking change increments the minor version.

## [Unreleased]

## [0.5.1] - 2026-12-24

### Security

- **`jsonwebtoken` 12 (was 9)**, clearing
  [GHSA-h395-gr6q-cpjc](https://github.com/advisories/GHSA-h395-gr6q-cpjc) from
  consumers' dependency trees. This crate was not exposed: it already refused a
  wrong-typed `nbf`. No API of this crate changes.
- The crypto backend is now `jsonwebtoken`'s `rust_crypto` (was `ring`), with
  `rsa` 0.10, which fixes RUSTSEC-2023-0071. If your own dependency tree also
  enables `jsonwebtoken/aws_lc_rs` on the same major version, install a
  `CryptoProvider` at startup: `jsonwebtoken` cannot pick one by itself.

## [0.5.0] - 2026-12-23

### Changed

- **The `metrics` feature now uses the `metrics` 0.25 facade** (was 0.24).
  A recorder is only reached through the facade version it was built
  against, so upgrade your exporter to one built on `metrics` 0.25 along
  with this crate. With an exporter still on 0.24 the build succeeds but
  this crate's counters and gauges are not recorded. No API of this crate
  changes.

## [0.4.1] - 2026-10-09

## [0.4.0] - 2026-10-05

Additive only; the minor bump follows this crate's convention of shipping new
public items in a new `0.x`.

### Added

- `env` feature: `config_value_from_env` / `config_value_from_lookup`, the
  `VAR` / `VAR_FILE` shape of `secret_from_env` for a value that is not a
  secret. A set `VAR` is returned exactly as set (empty and untrimmed
  included) instead of a blank one reading as unset, so an application
  replacing a plain `std::env::var` read with it keeps every value it read.
  A blank `VAR` beside a `VAR_FILE` yields to the file; a non-blank one is
  `EnvError::BothSet`; file errors are the same as `secret_from_env`'s.
- `env::read_secret_file` is now public: the bounded reader every `_env`
  function uses (regular file only, at most `MAX_SECRET_FILE_BYTES`), for
  passing to a `_lookup` function when the application supplies its own
  variable lookup instead of copying the checks. Its refusals (not a regular
  file, over the limit) are an `io::Error` of kind `InvalidInput` wrapping the
  new public `#[non_exhaustive]` `env::FileRefused`, which a direct caller
  recovers with `downcast_ref`.

## [0.3.1] - 2026-10-01

### Security

- **`McpToolScopes` per-tool scope bypass (affects 0.2.0–0.3.0, `mcp`
  feature only).** When serde_json's `raw_value` feature is on in the
  server's build (axum enables it, so feature unification turns it on for
  most axum servers) and the MCP dispatcher parses bodies into
  `serde_json::Value`, `Value` reads an object whose first key is
  `$serde_json::private::RawValue` as the JSON inside that key's string. A
  `tools/call` (or a whole batch) wrapped that way was classified as an
  ordinary message needing only the default scopes, while the dispatcher ran
  the wrapped call — so a caller with the default scopes could run a tool
  configured to need more. `arbitrary_precision`'s
  `$serde_json::private::Number` key reshapes a value the same way. Now a
  message with either key anywhere in it (`method`, `params`, or any nested
  value) is unclassifiable and needs the strictest set (the default and
  every tool's scopes and claim clauses). This narrows accepted input — no
  real MCP client sends these keys — and ships as a patch release under the
  security-fix exception of this crate's semver policy. Found by the
  `mcp_tool_calls` fuzz target, whose oracle now treats such bodies
  separately from its `serde_json::Value` comparison. See `SECURITY.md`'s
  advisory.

## [0.3.0] - 2026-10-01

### Upgrading (0.3.0)

Every change in this release is additive; no code needs to change. Cargo
still treats `0.2` and `0.3` as incompatible, so a `"0.2"` requirement never
picks this release up: change your requirement to `"0.3"`.

### Added

- `AuthorizedToken::claim_values`, `claim_values_at`, `has_claim_value` and
  `has_claim_value_at` read a role or group claim from the verified claims
  without hand-rolled JSON walking: a string claim is one value (not split on
  whitespace), an array yields its string elements, and a nested claim is
  named by path segments (`&["realm_access", "roles"]`) so dotted claim names
  stay literal. Membership uses the same rule as `required_claims`
  (oauth-resource-server#53).
- `McpToolScopes` enforces per-tool claim requirements next to scopes
  (oauth-resource-server#53): `default_claim`/`try_default_claim` and
  `tool_claim`/`try_tool_claim` add a clause (the top-level claim must hold
  at least one of the values, matched as `has_claim_value`; every clause must
  hold), and `claims_for_tool` reads them back as `(claim, values)` pairs. A
  tool configured by `tool` or `tool_claim` needs only its own scopes and
  clauses; a batch needs the union, an unclassifiable body every clause in
  the configuration, and clauses on the same claim are never merged. A
  missing claim value is the same 403 as a missing scope, with a challenge
  naming scopes only (no claim name or value enters `WWW-Authenticate`);
  `auth.reason` stays `insufficient_scope`, and the refusal log line adds a
  `required_claims` field with the claim names, never values. A static token
  meets a clause only with `static_token_bypasses_scopes()`. New error
  variant `McpScopesError::InvalidClaimRequirement` (a blank claim name, no
  values, or a blank value). Configurations without claim clauses behave and
  log exactly as before.

## [0.2.0] - 2026-09-29

### Breaking changes (0.2.0)

This is the 0.2.0 breaking batch. **Upgrading from 0.1.x:** change your
requirement to `oauth-resource-server = "0.2"` (Cargo treats 0.1 → 0.2 as
incompatible, so a `"0.1"` requirement never picks it up). No response
changes: the 401/403 split, every `WWW-Authenticate` challenge and every
response body are byte-for-byte what 0.1 sent.

- **`TokenRejection::Invalid` holds an `InvalidToken` instead of a
  `String`.** `InvalidToken` (`#[non_exhaustive]`, `Clone`, `Debug`,
  `PartialEq`, `Eq`) has `kind()`, a stable `InvalidTokenKind`, and
  `detail()`, the log-only reason text 0.1 carried. `InvalidTokenKind`
  (`#[non_exhaustive]`, `Copy`, `Hash`) names which check refused the token —
  `TooLarge`, `NotJwt`, `MalformedHeader`, `CriticalHeader`,
  `AlgorithmNotAllowed`, `TypeNotAllowed`, `KeyNotFound`,
  `KeySetUnavailable`, `MalformedToken`, `BadSignature`, `Expired`,
  `NotYetValid`, `WrongIssuer`, `WrongAudience`, `MissingClaim`,
  `MalformedClaim`, `SenderConstrained`, `StaticTokenMismatch`,
  `NoMechanism`, `OAuthTokenRequired`, `StaticTokenRequired`, `Other` — and `as_str()` gives each a
  stable `snake_case` label for metrics (`"expired"`, `"key_set_unavailable"`,
  ...). Every refusal the crate makes carries its specific kind;
  `KeySetUnavailable` separates an authorization-server outage from junk
  traffic, including an unknown `kid` inside the 60 s refetch cooldown when
  the last refresh failed or no key is held (a healthy key set gives
  `KeyNotFound`), and a present-but-unreadable `exp`, `iss` or `aud` is
  `MalformedClaim`, not `MissingClaim`. The kind a refusal carries and the labels are part of the semver
  contract; the detail text is not. Closes oauth-resource-server#1 (narrowed:
  `InsufficientScope` stays a unit variant, `Missing` is unchanged, and
  `authenticate()`'s precedence is unchanged).

  Migration. `InvalidToken` stands in for the old `String` wherever it can:
  `Display` is the old reason text byte for byte; it implements
  `Deref<Target = str>`, an inherent `as_str()`, `From<String>` and
  `From<&str>` (kind `Other`), `From<InvalidToken> for String`,
  `std::error::Error`, `PartialEq` with `str`, `&str` and `String` in both
  directions, and, with the `serde` feature, `Serialize` — as its kind's
  `as_str()` label (`"expired"`), **not** the detail: a derived response
  type or `json!` holding the reason must never carry the log-only text into
  a body. Equality, between two `InvalidToken`s too, compares the detail
  only, so `assert_eq!(r, TokenRejection::Invalid("..".into()))` against a
  refusal the crate made keeps passing; assert `kind()` when the kind
  matters. So logging a reason, `reason.contains(..)`, `reason.as_str()`,
  `reason == "..."`/`"..." == reason`, comparing with a `String`,
  `let s: String = reason.into()`, `Box<dyn Error>` from it,
  `json!({"reason": reason})` (with `serde`), `Invalid("..".into())`,
  `Invalid(s.into())` and `Invalid(_)` patterns keep compiling.
  `json!({"reason": reason})` (or a `#[derive(Serialize)]` field holding
  it) now produces the kind label, `{"reason": "expired"}`, where 0.1's
  `String` produced the reason text; serialize `reason.detail()` where a
  log record wants the text. What still fails to compile, each with its fix:
  - a `String`-typed parameter, binding or struct field given the reason
    (`log(reason)` with `fn log(_: String)`, `let s: String = reason`,
    `Event { reason }` with `reason: String`): pass `reason.into()` or
    `reason.to_string()`;
  - `reason.clone()` or `reason.to_owned()` stored into a `String` (they
    now give an `InvalidToken`): use `reason.to_string()`;
  - building the variant from a `String` expression —
    `Invalid(String::new())`, `Invalid(string_var)`, `Invalid(format!(..))`:
    add `.into()`;
  - a `&String` or `Option<&String>` taken from the reason: take `&str`
    (`reason.as_str()`) instead;
  - `json!({"reason": reason})` without the `serde` feature: enable it, or
    use `reason.as_str()`.

  The `{:?}` form of `TokenRejection::Invalid` changes from
  `Invalid("reason")` to
  `Invalid(InvalidToken { kind: Expired, detail: "reason" })`, which the
  layers' `OAuth bearer auth rejected` log line (`reason = ?rejection`)
  shows: `Debug` is derived, so it now carries the kind too. Log text is not
  a stable API; match `kind()`, and use `kind().as_str()` as a metrics
  label, rather than parsing either form.
- **`OAuthConfig` has three new fields, all default-off**, so a config that
  sets none of them validates exactly as in 0.1. Breaking only for an
  exhaustive `OAuthConfig { .. }` literal or pattern that names every field:
  add `..OAuthConfig::default()` (functional-record update and serde/env
  configs are unaffected). Each is also on `ResolvedOAuthConfig`, has an env
  variable, and is checked in `OAuthValidator::verify` after the single
  signature-and-claims `decode` and the existing `iss`/`nbf`/`cnf` rechecks,
  before the scope check (so each refusal is a 401, never a 403). Closes
  oauth-resource-server#7.
  - `allowed_client_ids: Vec<String>` (`<PREFIX>ALLOWED_CLIENT_IDS`,
    whitespace-split): the token's `client_id`, else `azp` (the same reading
    as `AuthorizedToken::client_id`, now shared), must be listed; no client
    or another one is `InvalidTokenKind::ClientNotAllowed`. Stricter than
    that accessor in one way: a `client_id` that is present but empty or not
    a string is refused, never read past to `azp`. For
    authorization servers that stamp an audience shared by many clients.
  - `max_token_age_secs: Option<u64>` (`<PREFIX>MAX_TOKEN_AGE_SECS`):
    `now - iat` may not exceed it plus `leeway_secs` (`TokenTooOld`); with
    it set, a missing `iat` is `MissingClaim`, a non-NumericDate one
    `MalformedClaim`, and one more than the leeway in the future
    `NotYetValid`. `resolve` refuses `0` and anything over the new
    `MAX_TOKEN_AGE_SECS` (30 days) with `ProblemKind::TokenAgeOutOfRange`.
  - `required_claims: BTreeMap<String, serde_json::Value>`
    (`<PREFIX>REQUIRED_CLAIMS`, one JSON object): each claim must equal the
    value (JSON equality) or, when the token's claim is an array, contain it.
    Missing is `MissingClaim`, anything else (`null`, an object, an array
    without it) `ClaimMismatch`. `resolve` refuses a blank name, one of
    `iss`/`aud`/`exp`/`nbf`/`iat`/`cnf` (already checked by this crate), and
    a value that is not a string, number or boolean
    (`ProblemKind::InvalidRequiredClaim`); an array value may later mean "any
    of these", additively. Naming a scope claim (`scope`, `scp`, a
    `scope_claims` entry) or `azp`/`client_id` is logged as a startup `warn`,
    not refused.
  - New `InvalidTokenKind` variants `ClientNotAllowed`, `TokenTooOld`,
    `ClaimMismatch`; new `ProblemKind` variants `TokenAgeOutOfRange`,
    `InvalidRequiredClaim` (a blank `allowed_client_ids` entry is
    `EmptyListEntry`); new constant `MAX_TOKEN_AGE_SECS`.
- **Problem text can show a URL redacted.** A downstream test that pins
  `ConfigError` message text may see a URL value that carried a credential
  (userinfo, or a `jwks_uri` query) redacted and normalized, with
  `(shown normalized, credential masked)` appended, instead of the raw
  value it quoted before (oauth-resource-server#38, described under Security
  below). Message text was never a stable API; match
  `ConfigProblem::kind()` and `keys()` instead.
- `Cargo.toml`'s version is `0.2.0`.

### Added

- `env::MAX_SECRET_FILE_BYTES` (64 KiB) and two `EnvError` variants,
  `NotAFile` and `FileTooLarge`, for the `_FILE` hardening under Security
  below (`EnvError` is `#[non_exhaustive]`, so they are additive).
- Observability (oauth-resource-server#11), all additive: no message text,
  log level, response or public signature changes.
  - Every auth-outcome log event of both layers, `RequireScopes`,
    `McpToolScopes` and the axum extractors carries stable, low-cardinality
    fields next to its existing ones: `auth.outcome` (`accepted`,
    `rejected`, `passed_through`), `auth.mechanism` (`static`, `oauth`,
    `none`), and on a refusal `auth.reason` (an `InvalidTokenKind` label,
    `missing`, `insufficient_scope`, or `misconfigured` for the
    `error`-level wiring mistakes) and `auth.status` (401, 403, 500). An
    accepted static token is now logged too, at `debug`
    (`Static bearer auth accepted`), with `auth.static_label` for a labeled
    entry.
  - Tracing spans: `oauth_rs.validate` and `oauth_rs.validate_cached`
    (`debug`; the unverified header's `kid` and `alg`, cut to 128
    characters with anything outside printable ASCII escaped — the raw
    strings when the header cannot be parsed — and the outcome), `oauth_rs.jwks_refresh` and `oauth_rs.jwks_discovery`
    (`info`; the JWKS/issuer host only, the result, the keys held). A
    refresh a request triggers is a child of that request's span. A
    disabled span formats and allocates nothing.
  - A `metrics` feature (off by default; the `metrics` 0.24 facade, MSRV
    1.71.1): counters
    `oauth_rs_requests_total{stage, outcome, mechanism, reason}` (one per
    decision; `stage` is `layer`, `route` or `handler`) and
    `oauth_rs_jwks_refresh_total{issuer_host, result}`, and a gauge
    `oauth_rs_jwks_keys{issuer_host}` (set at construction too, so seeded
    keys show), named in the new `observability` module
    (`describe_metrics()` registers HELP text and units). `issuer_host` is
    the configured issuer's host, one value per validator. Without the
    feature there is no new dependency.
  - The field, span and metric names and their values are covered by
    semver (the README's new "Observability" section lists them all);
    message text still is not.
- Per-route and per-operation scope requirements, with a 403 challenge per
  request (oauth-resource-server#4, including the typed per-handler scope
  extractor deferred from oauth-resource-server#8). All additive: no
  existing signature or response changes, and a layer built without the new
  settings answers exactly as before. Every new check runs on the token the
  layer already validated (one validator, one key cache — the old advice to
  put a second layer with its own validator on the routes that need more is
  gone), is an exact all-of match like the validator's own, and refuses with
  403 and `Bearer error="insufficient_scope", scope="<the validator's
  required scopes, then the request's>", resource_metadata="…"`, so a client
  that re-authorizes for exactly that set passes.
  - `OAuthValidator::insufficient_scope_challenge_for(scopes, description)`:
    the per-request 403 challenge, with an optional `error_description`.
    Always a valid header value: an entry that is not a scope-token is left
    out of `scope`, and every `"`, `\`, control and non-ASCII character of
    the description becomes a space (RFC 6750 §3's character set), so it can
    neither end its quoted string nor split the header; it is cut to 256
    bytes. With the configured scopes and no description it is
    `insufficient_scope_challenge()` byte for byte.
  - `refusal_for_scopes(rejection, oauth, scopes, description)`: `refusal()`
    with that 403 challenge, for a hand-built integration.
  - `AuthorizedToken::require_scopes(&[..]) -> Result<(), MissingScopes>`,
    the validator's own scope matching; `MissingScopes`
    (`#[non_exhaustive]`, `required()`, `missing()`, `Display` naming the
    missing scopes, `From<MissingScopes> for TokenRejection` giving
    `InsufficientScope`).
  - `AuthLayerBuilder::require_scopes` / `HttpAuthLayerBuilder::require_scopes`
    and `static_token_bypasses_scopes` on both. `build` refuses an entry that
    is not a scope-token (`AuthLayerError::InvalidScope`) and scopes with no
    OAuth validator and no bypass (`AuthLayerError::ScopesNeedOAuth`), and
    `build_with_decision` refuses an `Unauthenticated` decision on a builder
    with scopes (`AuthLayerError::ScopesWithoutAuthentication`) rather than
    drop them; all three variants are new (the enum is
    `#[non_exhaustive]`).
  - `http_layer::RequireScopes` (also `axum::RequireScopes`) and
    `RequireScopesService`: a route layer behind either authentication layer.
    `new` panics on a scope that is not a scope-token (for literals);
    `try_new` returns `http_layer::InvalidScope` (`#[non_exhaustive]`,
    naming the scope; also `axum::InvalidScope`) for configured scopes.
    Both layers now insert a private marker into every request they pass, so
    it refuses with the layer's own status, challenge and `on_reject` body; a
    request with no credential behind an `optional()` layer gets the layer's
    401, one behind `allow_unauthenticated()` a 401 with
    `DEFAULT_STATIC_CHALLENGE`, and a route no layer covers a 500 (logged at
    `error`). Behind a strict layer wrapping an inner `allow_unauthenticated`
    one, it judges the outer credential and answers with the outer layer's
    403 step-up; behind a static-only layer its 403 carries the bare
    `Bearer error="insufficient_scope"` (as does `refusal_for_scopes`
    without a validator).
  - `axum::Scoped<S>` and `axum::ScopeSet`: an extractor for an OAuth token
    carrying every scope of a type-level set, refusing through the layer's
    own refusal path (a static token gets the 403 too; behind an
    `optional()` `HttpAuthLayer`, no credential gets that layer's 401). A
    `ScopeSet` holding an invalid scope is a compile error (a `const`
    assertion).
  - **Static tokens and scopes.** A static token has no scopes, so every new
    requirement refuses it with 403 unless `static_token_bypasses_scopes()`
    opts in (on the layer builders, `RequireScopes` and `McpToolScopes`).
    Fail-safe by default: in dual mode a static token was never held to the
    validator's scopes, and it still is not; only a requirement the
    application now adds by name applies to it.
  - The `mcp` feature (implies `tower`; adds `http-body` and `bytes`, both
    already in every build, and no MCP SDK): `mcp::McpToolScopes`, a tower
    layer requiring scopes per MCP tool (`new().default([..]).tool(name,
    [..])`, or `try_default`/`try_tool`/`try_body_limit` returning
    `McpScopesError` for configured values) by reading the JSON-RPC
    `tools/call` in a request body, under any method. The body is
    read under a limit enforced while streaming (`body_limit`,
    `DEFAULT_BODY_LIMIT` 1 MiB, `MIN_BODY_LIMIT` 4 KiB to `MAX_BODY_LIMIT`
    64 MiB; larger is 413, unread past the limit) and passed on
    byte-identical. A batch needs every scope any of its messages needs; a
    body it cannot classify with certainty (not JSON, a `tools/call` with no
    readable string `params.name`, a repeated `method`/`params`/`name`)
    needs every configured scope; an empty body (`Content-Length: 0`, no
    chunks, a `GET`) and other methods need the default. Every request's
    body is read, whatever its method or size hint. With no credential, a
    request gets the layer's 401 when what it needs is not empty (before its
    body is read when every request needs a scope), and is served when it
    needs nothing, such as an anonymous `initialize` behind an empty
    default. It parses in one streaming
    pass that builds no document (about the body's size in memory, whatever
    the batch length). Tool names are matched exactly, byte for byte after
    JSON decoding — the MCP server's dispatcher must be exact too. Body reads
    have no timeout of their own; set one on the server. It never logs body
    content.
- Several static tokens at once, for rotating a static API key with no
  downtime or for one key per client, with the matched key reported. All
  additive: every existing signature (`authenticate`, `static_token_policy`,
  `StaticTokenDecision`, both builders' `static_token`, the unit
  `Credential::StaticToken`) is unchanged, and a layer or `authenticate` call
  that uses one static token answers exactly as before.
  - `StaticTokens`: an opaque set of secrets, each with an optional label
    (`single`, `new().with(label, secret)`, `len`, `is_empty`, `labels`,
    `MAX_LABEL_LEN`). `with` refuses (`StaticTokensError`) a blank secret, a
    secret already in the set, a repeated label, and a label that is not 1 to
    64 visible ASCII characters. Its `Debug` prints the count and labels only,
    and it wipes its copies of the secrets on drop (`zeroize`, already in
    every build through `rustls-pki-types`, is now a direct dependency). So
    do the layer builders' single `static_token` and the `env` loaders'
    intermediate copies (`secret_from_env`'s untrimmed value, now also
    wiped, with its return type unchanged). Not wiped: strings the caller
    passes in or keeps, `secret_from_env`'s returned `String`,
    `StaticTokenDecision`'s `String` payload, and the process environment.
  - `authenticate_with_static_tokens(candidates, Option<&StaticTokens>,
    oauth)`, returning `(Credential, Option<StaticTokenMatch>)` with the same
    candidate and refusal rules as `authenticate`, which now runs the same
    code over a one-entry set. Every candidate is compared with every entry
    in constant time, with no early exit once one matches.
  - `StaticTokenMatch` (`label()`): inserted into request extensions by both
    layers next to every `Credential::StaticToken` (unlabeled for a single
    `static_token`), removed when a layer accepts an OAuth token and by an
    `optional()` layer, and an axum extractor (plain and `Option`) with the
    same fail-closed rules as the `AuthorizedToken` extractor.
  - `AuthLayerBuilder::static_tokens`/`optional_static_tokens` and the same
    on `HttpAuthLayerBuilder`. With `static_token` the two are merged (a
    secret given both ways counts once, under the set's label); an empty set
    is no credential. `build_with_decision` keeps the set, merged with the
    decision's token, for `StaticOnly`/`StaticAndOAuth`, drops it on
    `StaticIgnored`, and refuses it alongside `OAuthOnly`/`Unauthenticated`
    with the new `AuthLayerError::DecisionWithoutStaticToken`.
  - `env::static_tokens_from_env`/`static_tokens_from_lookup`: `<VAR>`
    (labeled `env::CURRENT_KEY_LABEL`, `"current"`) plus `<VAR>_NEXT`
    (`env::NEXT_KEY_LABEL`, `"next"`), each also as `_FILE`, with
    `secret_from_env`'s rules; equal values are one entry, and `<VAR>_NEXT`
    without `<VAR>` is the new `EnvError::NextWithoutCurrent`. Both keys
    failing is the new `EnvError::Several`, so both are reported at once.
  - README: "Rotating a static API key with zero downtime", and the security
    model's constant-time and log-safety notes for several keys.
  Closes oauth-resource-server#3.
- A general-purpose consumer test harness in the `testing` feature.
  `testing::TestAuthority::start().await` runs a loopback fake authorization
  server with OpenID Connect and RFC 8414 discovery and a JWKS, and exposes
  `issuer()`, `jwks_uri()`, `jwks_fetches()`, `discovery_fetches()`,
  `set_response_delay(Duration)`, `rotate_key()` (publishes the other
  throwaway RSA key beside the old one), `withdraw_old_key()`,
  `config(|c: &mut OAuthConfig| ..)` (a `ResolvedOAuthConfig` for that
  authority with neutral defaults: resource `https://api.example.test/`,
  audience `https://api.example.test/audience`, required scope `api:read`,
  `KeyNaming::Dotted("oauth")`; it panics with the `ConfigError` text if the
  adjusted config does not resolve) and `token()`. Dropping the authority stops
  its server. `testing::TokenBuilder` (`subject`, `scopes`, `audience`,
  `audiences`, `issuer`, `expires_in`, `expired`, `not_before_in`,
  `issued_ago`, `typ`, `without_typ`, `alg`, `kid`, `claim`, `without_claim`,
  `sign`) builds a token the `config` validator accepts by default and signs
  RS*/PS*/ES256/EdDSA with the matching published throwaway key. The served
  JWKS holds one labelled JWK per algorithm (`test-key-a` for RS256,
  `test-key-a-rs384`, `-rs512`, `-ps256`, `-ps384`, `-ps512`, the same for
  `test-key-b`, plus the P-256 and Ed25519 keys), so no key is alg-less and
  no validator logs the ambiguous-key warning. Also `testing::KID_B`, `N_B`
  and `jwk_rsa_b()` (the public half of the existing `KEY_B_PEM`). Every
  existing `testing` item is unchanged. Documented: `testing` follows semver
  like the rest of the crate, and a handler test that skips validation can
  build an `AuthorizedToken` with `AuthorizedToken::new(..).with_claims(..)`.
  Closes oauth-resource-server#12.
- `OAuthValidator::builder(&resolved)` returns an `OAuthValidatorBuilder` for
  how the validator fetches its keys; `build()` returns the validator or a
  `ValidatorError`, and with no option set it is exactly
  `OAuthValidator::new`, which is unchanged. Options (code, not
  `OAuthConfig` fields, so the config format is untouched):
  `add_root_certificate_pem(&[u8])` adds one CA certificate or a PEM bundle
  (never a private key, which is refused) as
  TLS trust anchors on top of the TLS feature's own roots, with every TLS
  feature (an authorization server behind a private CA no longer needs
  `native-tls` or `rustls-tls-native-roots`); `proxy(url)` sends every
  non-loopback metadata/JWKS fetch through an explicit `http(s)://` proxy,
  replacing the environment (`HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`/
  `NO_PROXY`) and system proxies reqwest honors by default, refusing a credential in a plain-http URL to a
  non-loopback proxy without `allow_insecure_http`, and never shown
  unredacted (a refused one not at all); `fetch_timeout(Duration)` replaces the fixed 10 s
  request timeout, within 1 s to 60 s (`DEFAULT_FETCH_TIMEOUT`,
  `MIN_FETCH_TIMEOUT`, `MAX_FETCH_TIMEOUT`); and `initial_jwks(&str)` seeds
  the key cache with a JWK Set, parsed and narrowed exactly like a fetched
  one and replaced by the first successful refresh — `key_set_status()`
  reports the seeded keys in `keys` with `last_attempt`/`last_success` still
  `None`. A refused option is one of four new `ValidatorError` variants
  (`FetchTimeoutOutOfRange`, `InvalidRootCertificate`, `InvalidProxy`,
  `InvalidInitialJwks`; the enum is `#[non_exhaustive]`). No `reqwest` type
  is in the new API. Part of oauth-resource-server#10; the pluggable key source and a
  runtime-agnostic background refresh it also proposes are not built.
- `AuthorizedToken` now carries the verified claims and token metadata, so a
  handler no longer decodes the JWT a second time: `issuer`, `audiences` (a
  string `aud` normalized to a list), `expires_at`, `issued_at`, `client_id`
  (`client_id`, else `azp`) and `jti`, plus `claims()` (the raw claim map) and
  `claims_as::<T>()` (deserialize it into your own type). They are filled from
  the claims the single signature-verifying decode already produced; no
  validation check changed. The struct is `#[non_exhaustive]`, so this is not
  a breaking change. `AuthorizedToken::new` is unchanged and defaults the new
  fields (empty issuer, audiences and claims; `expires_at` 2100-01-01), and
  `with_claims`, `with_issuer`, `with_audiences`, `with_expires_at`,
  `with_issued_at`, `with_client_id` and `with_jti` set them for handler tests.
  A fractional `exp`/`iat` is rounded as `jsonwebtoken` rounds it, and one beyond
  9999-12-31T23:59:59Z saturates to that instant.
  Closes oauth-resource-server#6.
- axum extractors (feature `axum`): `AuthorizedToken` and `Credential`
  implement `FromRequestParts`, and `Option<AuthorizedToken>` /
  `Option<Credential>` work through `OptionalFromRequestParts`. A handler can
  take `credential: Credential` instead of `Extension<Credential>`. When the
  `AuthLayer` inserted nothing, the extractor refuses with that layer's own
  401 and `WWW-Authenticate` challenge (built by the same code as the layer's
  refusals, `on_reject` body included); the `Option` forms return `None`. On
  a route no `AuthLayer` covers, all four answer 500 and log at `error`
  instead of reading the request as anonymous. `Extension<..>` extraction
  keeps working unchanged.
- `AuthLayerBuilder::optional()`: a request that presents no credential
  passes through with nothing inserted (logged at `debug`). A presented but
  refused credential (invalid, expired, unknown, wrong static token, or
  valid without the required scopes) gets the same 401/403 and challenge as
  without `optional()`. "No credential" means every value of every configured
  source header is absent or blank, as `authenticate()` classifies `Missing`;
  a header value that is not visible ASCII, a non-blank later value of a
  repeated header, any `DPoP`-scheme value and a `Bearer` value followed by a
  tab and a token count as presented and are refused. An optional layer
  removes any `Credential`/`AuthorizedToken` an outer layer inserted, so a
  pass-through always extracts as `None`; strict layers are unchanged (their
  extensions accumulate, now documented under "Nested layers"). `build()`
  still refuses a layer with no static token and no validator.
- `OAuthValidator::key_set_status()` returns a `KeySetStatus`
  (`#[non_exhaustive]`): the number of usable signing keys held, the JWKS URL
  in use (configured or discovered), when a refresh was last attempted and
  last succeeded, and the last refresh error. `OAuthValidator::is_ready()` is
  true once at least one key is held. Both are synchronous and passive — no
  I/O, and they never wait on a refresh in flight — so a readiness probe, a
  status page or a metrics scrape can poll them; `refresh_now()` fetches
  every time and does not belong in a probe. The README has a
  readiness/liveness probe recipe
  (oauth-resource-server#9).
- `RefreshError::kind()` and the `#[non_exhaustive]` `RefreshErrorKind`
  (`Discovery`, `Fetch`, `Parse`, `NoUsableKeys`, with `as_str()` labels): the
  stage a key refresh failed at, safe to show where the full error message
  (which names URLs and repeats upstream error text) is not.
- `refusal()` and `refusal_with_static_challenge()`, with the `Refusal`
  result (`status: u16`, `www_authenticate: Option<String>`,
  `#[non_exhaustive]`): the framework-free mapping from a `TokenRejection` to
  its status (401, or 403 for insufficient scope) and `WWW-Authenticate`
  challenge (the validator's with OAuth; otherwise `DEFAULT_STATIC_CHALLENGE`,
  another of the caller's choosing, or none). The axum layer now makes its
  refusal decision through the same private function, so a non-axum
  integration built on `authenticate()` + `refusal()` sends exactly what the
  layer sends; the axum layer's responses are unchanged.
  `DEFAULT_STATIC_CHALLENGE` is now also exported at the crate root
  (`axum::DEFAULT_STATIC_CHALLENGE` is the same constant). The challenge
  returned is always a valid header value: a caller's static challenge with
  any byte outside visible ASCII, SP and HTAB (a CR or LF, say) is replaced by
  `DEFAULT_STATIC_CHALLENGE`.
- A `tower` feature with `http_layer::HttpAuthLayer` (built with
  `HttpAuthLayerBuilder`, wrapping into `HttpAuthService`): the axum layer's
  check for any `tower` service over `http::Request<ReqBody>` /
  `http::Response<ResBody>`, whatever the body types (hyper, tonic, ...). Same
  builder settings, fail-closed build, sensitive credential headers,
  `WWW-Authenticate` on every 401/403, log levels (target
  `oauth_resource_server::http_layer`) and `Credential`/`AuthorizedToken` request
  extensions. A refusal's body is `ResBody::default()` unless an `on_reject`
  closure builds the response; the layer then sets its status and challenge.
  (`RefusalResponse`, the bound both satisfy, is sealed: it can be named, not
  implemented.) The module is `http_layer`, not `tower`, so a downstream
  `use oauth_resource_server::*;` next to the `tower` crate stays unambiguous. Both layers share one
  implementation of the credential check. The `axum` feature now implies
  `tower`, and `CredentialSource`, `RejectContext` and `AuthLayerError` are
  defined in the `http_layer` module and re-exported, unchanged, from `axum`.
- `examples/hyper.rs`: a plain hyper 1.x server built on `authenticate()` and
  `refusal()`. The README's new "Using with other frameworks" section covers
  the tower layer, any other stack, and an actix-web middleware sketch.
  Closes oauth-resource-server#14.
- `OAuthValidator::invalid_token_challenge()` and
  `insufficient_scope_challenge()` (and so `refusal()`) always return a
  valid header value. A hand-edited `ResolvedOAuthConfig` whose challenge
  would not be one (a CR, LF or other control or non-ASCII character in
  `resource` or a scope; `resolve` refuses every such config) still builds a
  validator, as before, but it logs that once at `error` (the setting named,
  the URL redacted) and uses a fallback: `Bearer error="invalid_token"` /
  `Bearer error="insufficient_scope"`, with `scope` only when that is valid.
  Before, those strings could split a header in a hand-built integration.
  Both layers still refuse to build with such a validator
  (`AuthLayerError::InvalidChallenge`), exactly as the axum layer did.
- Structured configuration problems (oauth-resource-server#2), with no
  breaking change. `ConfigError::problem_details()` and
  `EnvOAuthConfig::problem_details()` return `ConfigProblem`s
  (`#[non_exhaustive]`): `kind()` (a `#[non_exhaustive]` `ProblemKind` with a
  stable `as_str()` label: `MissingRequired`, `InvalidUrl`, `InsecureHttp`,
  `BlankRequiredScope`, `MultiWordScope`, `InvalidScopeToken`,
  `EmptyListEntry`, `NoRequiredScope`, `EmptyScopeClaims`, `BadAlgorithm`,
  `NoAlgorithms`, `LeewayTooLarge`, `EnvLoad`, `EnvParse`, `Other`), `keys()`
  (the settings named, spelled through the `KeyNaming`), `message()` and
  `Display`. Match on the kind instead of the message text. Also added:
  `ConfigError::from_problems`, and `From<String> for ConfigProblem` (kind
  `Other`) so an application's own loader can mix problems in. The public
  `problems: Vec<String>` fields and `ConfigError::new` are unchanged and
  message text is byte-identical; `problems` is now rendered from the same
  list, and editing it in place does not update `problem_details()`. The
  `EnvError` variants were already `#[non_exhaustive]`.

### Security

- A key fetch that starts on a loopback URL (`localhost`, `*.localhost`,
  `127.0.0.0/8`, `::1`) may no longer be redirected off loopback. Such a
  fetch runs on the proxy-free loopback client, so a redirect to
  `https://idp.example/jwks` went out directly, skipping the explicit
  `OAuthValidatorBuilder::proxy` and any environment proxy the operator set
  for every non-loopback fetch. It is now refused whatever its scheme and
  whatever `allow_insecure_http` says. This narrows accepted input (a
  loopback JWKS or issuer that redirects elsewhere now fails to refresh);
  point the configuration at the final URL instead.
- The loopback client resolves every host name itself, to `::1` and
  `127.0.0.1` (the URL's port kept), never through DNS. `localhost` and
  `*.localhost` are exempted from `allow_insecure_http` and from every proxy
  **by name**, but only some resolvers answer `*.localhost` with loopback
  (RFC 6761 §6.3 says SHOULD): musl, glibc without nss-myhostname and some
  container DNS servers send it upstream, where whoever controls that DNS
  could receive a cleartext, proxy-free key fetch. The name now always means
  this host.
- A `<VAR>_FILE` is read only when it names a regular file, and only up to
  64 KiB (`env::MAX_SECRET_FILE_BYTES`): a directory, FIFO or device is
  `EnvError::NotAFile` before it is opened, and a bigger file
  `EnvError::FileTooLarge` after reading one byte past the limit. Before,
  `X_FILE=/dev/zero` grew memory until allocation failed and a FIFO nobody
  wrote to blocked startup forever. Operator-controlled paths, startup only;
  both are `ProblemKind::EnvLoad` from the config loader.
- An `allow_unauthenticated` layer (axum and `tower`) now marks every
  `Authorization` header value sensitive, as an enforcing layer marks its
  sources, so a credential a client sends anyway is not printed by a
  downstream `Debug` of the request.
- A non-scalar `required_claims` value is named by its JSON type in the
  problem text (`requires an object`), no longer echoed: it could hold
  anything, and the text reaches the startup log.
- The scope lists in the `OAuth bearer auth accepted` (`scopes`) and
  insufficient-scope (`present`) log fields go through the same 128-character
  per-value cut as every other token-derived log field.
- A loopback JWKS or discovery fetch (`http://localhost:…`, `127.0.0.0/8`,
  `::1`, allowed over plain http without `allow_insecure_http`) no longer
  goes through a proxy from `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (or the
  system settings). It used to when `NO_PROXY` did not list it, carrying the
  key fetch across the network in cleartext, where anyone on the path could
  substitute the keys. A fetch of a loopback URL now uses a second client
  with no proxy at all; every other fetch uses reqwest's own proxy handling,
  unchanged. Only loopback fetches that went through an environment or
  system proxy change. A redirect from a non-loopback URL to a loopback one
  stays in the normal client, as before (see the README's security model).
- `KeySetStatus::jwks_uri` and every other displayed URL now show a fixed
  placeholder when the URL has an `@` the parser did not read as userinfo
  (`http://alice:1234/s3cret@host` parses as host `alice`, port `1234`,
  path `/s3cret@host`), instead of printing it as-is.
- Log lines and key-refresh errors (`RefreshError`'s `Display`/`Debug`) now
  redact any userinfo (`https://user:pass@…` → `https://***@…`), query
  (`?***`) and fragment (`#***`) in the issuer, JWKS and discovery URLs they
  name, and quote upstream HTTP errors without the URL they would otherwise
  repeat. `resolve` accepts userinfo in `issuer`/`jwks_uri`, and the fetch
  sends it as HTTP Basic auth, so earlier releases could write that
  credential (or a secret query parameter) to the log. The fetch still uses
  the URL unchanged. The new `KeySetStatus::jwks_uri` is redacted the same
  way.
- The `Debug` output of `OAuthConfig`, `ResolvedOAuthConfig`,
  `OAuthValidator` and `AuthorizedToken` (its `issuer`), and so of
  `EnvOAuthConfig`, `AuthLayer`, `HttpAuthLayer` and their builders, which
  print them, now redacts the `issuer`, `jwks_uri` and `resource` URLs the
  same way (oauth-resource-server#38). `OAuthConfig`
  and `ResolvedOAuthConfig` had derived `Debug`, and the validator printed
  its issuer and resource raw, so `debug!(?config)` or `?layer` could write
  a URL's credential to the log. Every other field prints as before, and
  both types still implement `Debug`, `Clone`, `PartialEq` and (with
  `serde`) `Deserialize`/`Serialize`.
- `ConfigError` problems about a URL setting (`ProblemKind::InvalidUrl`,
  `InsecureHttp`) now quote the redacted URL instead of the raw value, in
  `Display`, `problems` and `problem_details()` alike, followed by
  "(shown normalized, credential masked)" when masking changed it. A value
  that does not parse as an absolute URL, one with no host, or one with an
  `@` inside what parsed as its path (`http://alice:1234/s3cret@host`) is
  quoted only when it cannot hold a credential (no `@`, `?` or `#`, and only
  visible ASCII, truncated to 128 characters); otherwise the problem names
  the setting and what is wrong with it, without the value. Only the message
  text changes, which is not part of the semver contract; the kinds and keys
  are unchanged, and no input is newly refused.
- `RejectContext`'s `Debug` (both layers' `on_reject` callback argument) now
  prints the request's path, with `?***` in place of any query, instead of
  the full URI: a client may send its bearer token as an `access_token`
  query parameter (RFC 6750 §2.3). The layers' own log lines already
  printed the path only.
- A plain-`http` `issuer`, `jwks_uri` or `resource` on a non-loopback host
  now needs `allow_insecure_http` however it is spelled. The check tested
  whether the raw string began with `http://`, while the URL parser, and
  reqwest's fetch, read `http:/host/…`, `http:host/…` and `HTTP:\\host\…` as
  `http://host/…`. Up to 0.1.2 `resolve` accepted such an `issuer`,
  `jwks_uri` or `resource` without the opt-in: for the first two, signing
  keys were then fetched over cleartext, where anyone on the path could
  substitute them; for `resource`, clients were told to send their bearer
  tokens to it over cleartext, where they can be read in transit. A `jwks_uri`
  discovered from a loopback `http` issuer had the same gap at run time. Both
  checks, the redirect check and the startup warnings now decide on the parsed
  URL. This narrows accepted input: only plain-`http` non-loopback URLs
  spelled that way, without the opt-in, are newly refused. It ships under the
  security-fix exception.
- A URL setting spelled in a form the parser has to repair (`https:/host`,
  `https:host`, `https:///host`, a `\` in the host part) is still accepted,
  and is now logged as a startup `warn` naming the setting and its canonical
  form. Such an
  `issuer` can never match a token's `iss`, and a `resource`'s challenge and
  metadata URLs are built from the raw text. The discovery and
  `resource_metadata` URLs built from such a value now stay on the host the
  parser reads in it: before, `https:///host/app` made the RFC 8414 discovery
  URL, and the `resource_metadata` URL, point at the host `.well-known`.

### Fixed

- A discovered `jwks_uri` whose fetch fails is dropped, so the next refresh
  reads the issuer's metadata again: an authorization server that moves its
  key set (metadata updated, old path gone) is followed without a restart.
  Before, the first discovered URI was kept for the life of the process and
  every refresh failed once it moved. A configured `jwks_uri` is unchanged.
  `KeySetStatus::jwks_uri` keeps showing the failed URI until the next
  discovery replaces it.
- An RSA JWK that could never verify a signature — a modulus that is not
  2048 to 8192 bits, not odd or not minimally encoded, or an exponent that
  is not an odd 3 to 2^33 - 1 — is skipped like an unparseable entry. It used
  to count as a held key (`KeySetStatus::keys`, `is_ready()`) while `ring`
  refused it at every verification, so a key set of only such keys read as
  healthy. The 64-key cap still counts every entry considered.
- A metadata or JWKS response is read only when its status is `2xx`. A `3xx`
  reqwest could not follow (no `Location`) used to be parsed as the document.
- A token header with `"kid": null` is refused as `MalformedHeader`.
  jsonwebtoken read it as no `kid` at all, which sent the token down the
  single-key fallback meant for a header without one.
- A signed payload whose `exp`/`nbf`/`iss`/`aud` jsonwebtoken cannot read
  (`"nbf": [1]`) is `InvalidTokenKind::MalformedClaim`, not `MalformedToken`;
  a payload that is not a JSON object at all stays `MalformedToken`. Still
  refused either way, after the signature.
- A required axum extractor (`AuthorizedToken`, `Credential`,
  `StaticTokenMatch`) behind an axum `allow_unauthenticated` layer nested
  inside an enforcing `HttpAuthLayer` now refuses with that outer layer's 401
  and challenge (`resource_metadata` included), as `RequireScopes` and
  `Scoped` already did on the same stack, instead of the open layer's bare
  `DEFAULT_STATIC_CHALLENGE`.
- `Scoped<S>` refuses through the innermost layer that ran (the one whose
  credential it judged), exactly as `RequireScopes` does, so the two send the
  same bytes on any stack. Behind an axum layer outside an `HttpAuthLayer`
  it used the outer axum layer's challenge and `on_reject`.
- A whitespace-only static token counts as none (fail closed, and loudly): a
  layer built with only one is `AuthLayerError::NoCredential` instead of a
  layer that silently admits nobody (blank candidates never match), and
  `static_token_policy` never treats one as "nothing configured" — with no
  OAuth it is `NoAuthConfigured` even under `allow_unauthenticated`, so it
  cannot open the routes; with OAuth it is `OAuthOnly`. An empty string is
  still plain "unset".
- `REQUIRED_CLAIMS` naming one claim twice (`{"tid": "a", "tid": "b"}`) is
  `ProblemKind::InvalidRequiredClaim` from the env loader, and a config file
  doing the same fails to deserialize, instead of silently keeping the last
  value.
- A whitespace-only `<PREFIX>REQUIRED_SCOPE` is `BlankRequiredScope`, as a
  blank `required_scope` in a config file always was, instead of reading as
  unset (which, with `ALLOW_UNSCOPED_TOKENS=true`, meant no scope check).
- The two startup warnings for a `required_claims` entry naming a scope
  claim or `azp`/`client_id` no longer carry a run of spaces mid-sentence.

### Changed

- `AuthorizedToken`'s `Debug` no longer derives: it prints every field but shows
  the verified claims as names only, since claim values can be personal data.
- The `serde` crate is now always compiled (it was already in every build,
  through `jsonwebtoken` and `reqwest`, and `claims_as` is bounded by
  `serde::de::DeserializeOwned`);
  the `serde` feature still exists and now only enables its derive macros. The
  `testing` feature no longer names `serde`.
- After a failed background key refresh while **no** key is held (the first
  load failed and none has succeeded since), `spawn_background_refresh` now
  retries after 5 s, doubling to at most 5 minutes, instead of after a minute
  doubling to an hour. A keyless validator refuses every token, and a
  readiness probe keeps away the traffic that would otherwise trigger a
  refetch, so it previously could stay keyless for up to an hour after the
  identity provider recovered. Once any key is held the schedule is
  unchanged (an hour between passes; a failed pass retried after a minute,
  doubling to an hour), as is the once-a-minute unknown-`kid` refetch limit.
- Minimum versions of direct dependencies raised, checked with `cargo
  update -Z direct-minimal-versions`: `jsonwebtoken` 9 -> 9.2 and `tokio`
  1 -> 1.15 (the next-older releases tried do not compile), plus `tracing`
  0.1 -> 0.1.29, `serde` 1 -> 1.0.152, `serde_json` 1 -> 1.0.64, `subtle`
  2 -> 2.5, `tower-layer` and `tower-service` 0.3 -> 0.3.3, which are what the
  resolver needs to resolve against `reqwest`'s and `axum`'s own minimums. A
  build that already resolves to current releases is unaffected; only a lock
  file pinning an older release of one of these needs updating. These are
  compile-time floors, not exhaustive searches for the oldest working release
  and not a claim that the test suite was run against them.
- Internal: the per-entry JWK parse in the JWKS fetch path is now its own pure
  function (`parse_jwks_entry`), behavior-identical, so it can be tested and
  fuzzed on its own.

### CI and tooling (maintainer-facing)

- CI now also runs
  `cargo semver-checks` against the latest crates.io release,
  `cargo hack --feature-powerset`, a minimal-versions build and
  `cargo deny check` (new `deny.toml`: licence allowlist, crates.io-only
  sources, duplicate-version warnings, advisories); `release.yml` repeats the
  `cargo deny` and semver checks on the tagged commit. A new `fuzz/` crate
  fuzzes the crate's own parsers, run nightly by `fuzz.yml` (never on pull
  requests); its entry points exist only under `--cfg fuzzing` and are not
  part of the public API or the published package. Two fuzz targets cover
  the per-scope work: `scope_challenge` (the per-request challenge on
  arbitrary scopes and descriptions) and `mcp_tool_calls` (the `mcp`
  feature's JSON-RPC classification, against `serde_json::Value` as an
  oracle). The `feature-powerset` job now also covers `mcp`, and `metrics`
  grouped with `testing` (`--group-features metrics,testing`: neither has a
  `cfg` touching the other, so this keeps 160 builds instead of 320). Two
  clippy runs were added to `checks` and `verify`,
  `--no-default-features --features rustls-tls,tower` and
  `rustls-tls,metrics,mcp`, after a dead-code warning shipped in every
  `tower`-only build (`all_scope_tokens`, now `cfg(feature = "axum")`).

## [0.1.2] - 2026-09-28

No library changes: the code, public API and behavior are identical to
0.1.1, and upgrading needs nothing.

### Changed

- Release process (maintainer-facing): a new version is now published to
  crates.io when the maintainer publishes a GitHub release for it, instead
  of automatically when a version bump merges to `master`. Merging to
  `master` now runs CI only. 0.1.2 is the first version released this way.

## [0.1.1] - 2026-09-28

### Documentation

- README: a new "CORS for browser-based clients" section, showing a
  `tower-http` `CorsLayer` on the protected and metadata routes, the
  Streamable HTTP headers/methods (`Mcp-Session-Id`, `Mcp-Protocol-Version`,
  `Last-Event-Id`, `DELETE`) a browser-based MCP client additionally needs
  allowed, and why `Access-Control-Expose-Headers: WWW-Authenticate` and
  `Mcp-Session-Id` are needed for a browser's JavaScript to read them. The
  doctest drives an actual preflight `OPTIONS` request (and a follow-up
  request) through the layered router with `tower::ServiceExt::oneshot` and
  asserts on the response headers, so it is exercised, not just compiled
  (#19).
- README: a new "Embedding `OAuthConfig` in your own config" section
  explaining that `OAuthConfig`'s `#[serde(deny_unknown_fields)]` is
  silently defeated by `#[serde(flatten)]` in an application's own config
  struct (a general serde limitation) and that the field should be nested
  instead (#19).
- README: clarified that an omitted `scopes_supported` resolves to the
  required scopes identically on the `serde` and `env` paths — the only
  path-specific difference is that the `env` loader cannot express an
  explicit empty list, which was already documented separately (#19).
- README: a new "Reading the token inside a tool handler" section under
  "Using with MCP", showing how `AuthorizedToken` reaches an MCP tool
  handler through `http::request::Parts` and describing how the rmcp SDK's
  `Extension<T>` extractor surfaces it (#19).
- No library behavior or public API change.

## [0.1.0] - 2026-09-28

The first release. The validator was extracted from mcp-md-wiki's OAuth
support
([mcp-md-wiki#308](https://github.com/St0nefish/mcp-md-wiki/issues/308)) into
a standalone, provider-agnostic crate. Every security behavior moved over
unchanged: the algorithm allowlist checked from the unverified header before
any key fetch, per-key algorithm narrowing, `iss`/`aud`/`exp`/`nbf` validated
inside one `jsonwebtoken::decode` call, JWKS discovery with an exact-issuer
match, an hourly background refresh with a 60-second cooldown on unknown-`kid`
refetches, and fail-closed handling throughout. The deliberate differences are
listed under "Changed" below.

MSRV: Rust 1.89. License: MIT.

### Added

- `OAuthConfig`, `OAuthConfig::resolve` and `ResolvedOAuthConfig`:
  all-or-nothing validation that reports every problem at once, with
  `KeyNaming` so problem messages and log lines use the application's own
  config-file keys or environment-variable names. `required_scope` (one) and
  `required_scopes` (a list) are combined, and every one is required. There
  is no default required scope, since the crate is not specific to any one
  application.
- No required scope with `require_at_jwt` off is refused by `resolve` unless
  `allow_unscoped_tokens: true` is set (the original always required a
  scope), because that combination accepts OIDC ID tokens issued to the same
  client as access tokens. A validator built that way still logs a `warn` at
  startup; an unscoped one with `require_at_jwt` on logs an `info` line.
- `allow_insecure_http`: a plain-`http` `issuer`, `jwks_uri` or `resource` on a
  non-loopback host is refused by `resolve` without it (RFC 8414 §2, RFC 9728
  §1.2). Loopback hosts are always allowed.
- `Algorithm` and `AlgorithmError`: a crate-owned algorithm enum with no HMAC
  or `none` variant, and a typed error from `parse_algorithm`.
- `TokenRejection` implements `std::error::Error`; its `Display` is the
  category only (`missing credential`, `invalid token`, `insufficient
  scope`), never the log-only reason.
- `OAuthValidator`: JWT access-token validation against a JWKS (RFC 9068),
  the RFC 9728 protected-resource metadata document, and the RFC 6750
  `WWW-Authenticate` challenges for `invalid_token` and `insufficient_scope`.
- `authenticate` and `static_token_policy`: the framework-free credential
  check and startup policy, usable without the `axum` feature. `authenticate`
  checks every candidate credential against every configured mechanism, so a
  bad credential in one header cannot hide a good one in another, and it
  decides from the signing keys already held before letting any candidate's
  unknown `kid` trigger a JWKS refetch.
- `axum` feature: `AuthLayer`, fail-closed by construction (the only
  pass-throughs are `AuthLayer::allow_unauthenticated()` and a
  `StaticTokenDecision::Unauthenticated` handed to `from_decision` or
  `build_with_decision`, both asked for by name), usable
  directly as a `tower::Layer` or as state for the `require_auth` middleware
  function; `AuthLayer::from_decision` and
  `AuthLayerBuilder::build_with_decision`, which turn a `static_token_policy`
  decision into a layer; `CredentialSource`, for reading credentials from
  more than one header; an `on_reject` callback for the refusal body, given a
  `RejectContext` with the rejection, the status and the request's parts; and
  `metadata_router` for the RFC 9728 well-known routes.
- `env` feature: `secret_from_env` and `secret_from_lookup` (with `VAR_FILE`
  support), and `oauth_config_from_env` and `unresolved_oauth_config_from_env`,
  which read `<PREFIX><FIELD>` variables with the same all-or-nothing
  validation as the `serde` path.
- `serde` feature: `Deserialize` and `Serialize` for `OAuthConfig`.
- `testing` feature: throwaway signing keys, JWK and token-minting helpers,
  and a fake JWKS server, for consumers' own tests.
- `rustls-tls` (default; trusts only the compiled-in Mozilla roots),
  `rustls-tls-native-roots` (rustls with the OS trust store) and `native-tls`
  features selecting the TLS backend for JWKS and discovery fetches. Enabling
  none is a compile error.
- `axum::AuthLayerBuilder::static_challenge` and `DEFAULT_STATIC_CHALLENGE`:
  without OAuth, every 401 carries `WWW-Authenticate: Bearer
  error="invalid_token"` (RFC 9110 §15.5.2) unless the application sets its
  own or opts out with `None`.
- Documentation: the README (also the crate-level rustdoc, so its examples
  are doctests), a provider guide with tested-level labels
  (`docs/providers.md`), and four runnable examples (`axum_basic`,
  `multiple_sources`, `standalone_validator`, `env_config`) that need no
  network access.

### Changed (relative to the mcp-md-wiki original)

- `AuthorizedToken::subject` and `principal` hold the verified claim
  verbatim; only this crate's log lines truncate them (to 128 characters).
  The original truncated the stored value, which made two long identities
  sharing a prefix compare equal.
- A token whose header does not parse is refused with its reason truncated
  like every other token-derived log value; the parser's error can echo an
  attacker-supplied `alg` string of up to the 16 KiB credential cap.
- `OAuthValidator::new` re-checks `leeway_secs` against `MAX_LEEWAY_SECS`
  (`ValidatorError::LeewayTooLarge`), since `ResolvedOAuthConfig`'s fields are
  public and may be changed after resolving.
- A plain-`http` `issuer`, `jwks_uri` or `resource` on a non-loopback host is
  refused at startup unless `allow_insecure_http` is set (the original
  accepted an `http` issuer with a warning); with the opt-in, each such URL
  is warned about. The same opt-in governs URLs reached at run time: a
  `jwks_uri` discovered from a loopback `http` issuer, and a redirect
  followed during a metadata or JWKS fetch, may not land on plain `http` on
  a non-loopback host without it (the original followed any redirect that
  did not leave `https`, and took any `http` `jwks_uri` from an `http`
  issuer).
- A token whose header lists critical extensions (`crit`, even an empty
  list) is refused (RFC 7515 §4.1.11). The original ignored `crit`.
- A token whose `nbf` is present but not a NumericDate (a string, a negative
  or out-of-range number) is refused. The original let `jsonwebtoken` skip
  such an `nbf`, which disabled the not-before check.
- A sender-constrained token (a `cnf` claim: DPoP, mTLS) is refused rather
  than accepted as a bearer token (RFC 9449 §7.2, RFC 8705 §3).
- A JWK whose `key_ops` is present without `verify` is never used to verify a
  signature, like a `use: enc` key.
- A JWK with no `alg` that could verify more than one allowlisted algorithm
  is still used, and now logged at `warn` (naming its `kid`) when it first
  appears (RFC 8725 §3.1).
- Every required and advertised scope must be an RFC 6749 §3.3 scope-token,
  and `issuer`, `resource` and `jwks_uri` may not contain a space, control or
  non-ASCII character. The original accepted both, and such a value could
  make every 401 go out without a `WWW-Authenticate` header.
- An omitted `scopes_supported` resolves to the required scopes, on the
  `serde` and `env` paths alike. The original defaulted it to an
  application-specific list; the crate has no application default. An
  explicitly empty `scopes_supported` is omitted from the metadata document
  (RFC 9728 §3.2: the original published `"scopes_supported": []`), the 401
  challenge then names the required scopes instead of leaving `scope` out,
  and the startup warning about required scopes missing from
  `scopes_supported` is not logged for it.
- The metadata URL keeps the resource path verbatim, trailing slash included
  (RFC 9728 §3.1): `https://api.example.com/v1/` is described at
  `.../oauth-protected-resource/v1/`. The original trimmed that slash.
- A JWKS refetch runs in a task of its own, so a request dropped mid-fetch
  (client disconnect, timeout layer) no longer spends the unknown-`kid`
  cooldown without loading keys. The background task retries a failed pass
  after a minute, backing off to an hour, instead of waiting a full hour, and
  stops when the validator is dropped.
- `axum::RejectContext`'s `Debug` prints header names only, and the layer
  marks the configured credential headers sensitive, so a logged request or
  context never shows the token.
- `AuthLayerBuilder::build` fails with `AuthLayerError::InvalidChallenge`
  when the validator's challenge is not a valid header value; the original
  logged a warning and sent 401s without `WWW-Authenticate`.
- `OAuthValidator::metadata` returns `&serde_json::Value` rather than a clone.

### Compatibility notes

- No `jsonwebtoken` type is part of the public API: `Algorithm` is this
  crate's own enum. Moving to a later `jsonwebtoken` major version (the
  reason for the 9.x pin is in `Cargo.toml`) is therefore not a breaking
  change here.
- The `testing` feature's `mint` and `mint_with` take claims as
  `&impl Serialize`, and `jwks_of` takes `&[serde_json::Value]`.
- Moving an existing deployment onto this crate: a configuration with no
  required scope and `require_at_jwt` off, which code built on "no required
  scope means any validated token" used to start, now fails `resolve` at
  startup. With the `env` loader, set `<PREFIX>REQUIRED_SCOPE` (the
  recommended fix), `<PREFIX>REQUIRE_AT_JWT=true`, or
  `<PREFIX>ALLOW_UNSCOPED_TOKENS=true` to keep that posture deliberately;
  with `serde`, the matching `required_scope`, `require_at_jwt` or
  `allow_unscoped_tokens` key. Likewise, a plain-`http` issuer, `jwks_uri` or
  resource on a non-loopback host needs `<PREFIX>ALLOW_INSECURE_HTTP=true`
  (`allow_insecure_http`).

[Unreleased]: https://github.com/St0nefish/oauth-resource-server/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/St0nefish/oauth-resource-server/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/St0nefish/oauth-resource-server/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/St0nefish/oauth-resource-server/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/St0nefish/oauth-resource-server/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/St0nefish/oauth-resource-server/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/St0nefish/oauth-resource-server/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/St0nefish/oauth-resource-server/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/St0nefish/oauth-resource-server/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/St0nefish/oauth-resource-server/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/St0nefish/oauth-resource-server/releases/tag/v0.1.0
