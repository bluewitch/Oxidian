# Oxidian technical specification

Oxidian is a self-hosted attack-surface mapper and CVE-range matcher. An operator lists the domains and networks they own. The tool records what it can see inside that allowlist and ranks services whose product and version fall inside a published vulnerable range.

This is a clean-room design, licensed MIT OR Apache-2.0. Do not copy code, schemas, or data models from GPL projects, including cvENGINE/CVEngine or reNgine.

No exploits. No payloads. No vulnerability-verification exploits, no brute-force or credential spraying, and no evasion or stealth techniques. The allowlist is a technical backstop, not a substitute for authorization.

[ARCHITECTURE.md](ARCHITECTURE.md) maps the code in this tree, the threat model for the tool itself, and the roadmap. Where this document describes a contract the code does not implement yet, the section says so.

## Workspace

Cargo workspace, one library crate per boundary. Libraries do not shell out to each other. `oxidian-core` does not depend on HTTP, DNS, or SQL. The CLI is the composition root.

| Role | Crate | Responsibility |
| --- | --- | --- |
| core | `oxidian-core` | `Target`, `Asset`, `Service`, `Finding`, `ScopePolicy`, TOML config, inventory trait |
| discovery | `oxidian-discovery` | Passive certificate-transparency lookup and DNS, both filtered by the allowlist |
| probe | `oxidian-scan` | Read-only service detection. This is the probe role; there is no second scanner crate |
| intel | `oxidian-intel` | CISA KEV, FIRST EPSS, disk cache, NVD CVE API 2.0 client |
| match | `oxidian-match` | Bounded version ranges and ranking |
| store | `oxidian-store` | sqlx Postgres pool, migrations, finding reads for drift |
| api | `oxidian-api` | axum routes: `/health`, `/assets`, `/findings` |
| cli | `oxidian-cli` (binary `oxidian`) | Subcommands below |
| alert | `oxidian-alert` | Webhook body and POST when `OXIDIAN_WEBHOOK_URL` is set |

Data flow:

1. **Scope.** Load `oxidian.toml` and compile a `ScopePolicy`. An empty allowlist refuses every command except `init`.
2. **Discover.** For each allowlisted domain, query certificate transparency, keep names the policy admits, then resolve those names. Keep addresses that fall in an allowlisted CIDR. Drop the rest.
3. **Probe.** Only after the scope gate. Read-only metadata: TLS certificate fields, HTTP status and server header, banner text, or an `nmap -sV` XML document. Open ports become `Service` values. A domain-only allowlist cannot start an active scan.
4. **Intel.** Sync public vulnerability feeds into a local cache. Feeds are not scan targets.
5. **Match.** A service matches an advisory only when the normalized product is equal and the version sits in a bounded range. Rank KEV above EPSS above CVSS. Attach a confidence tier.
6. **Store.** sqlx writes assets, services, and findings. A later run diffs the finding set against the previous one.
7. **Report and API.** `report` prints the current set and, with `--diff`, the drift. `serve` exposes the same inventory on localhost.

## Dependencies

Versions are workspace dependencies in the root `Cargo.toml`. Crates named here that are not in that table are the specified implementation for a later slice; they are not linked in this tree.

| Crate | Role |
| --- | --- |
| `clap` | CLI parser, including `--dry-run`, `--diff`, and `--format` |
| `tokio` | Async runtime, process spawn for naabu and nmap, timeouts |
| `serde` | Config, feed documents, findings, report JSON |
| `toml` | `oxidian.toml` |
| `ipnet` | CIDR parse and containment |
| `hickory-resolver` | DNS after the name has passed the scope gate |
| `reqwest` (rustls, no default features) | crt.sh, KEV, EPSS, and the NVD client |
| `tokio-rustls` | On the tree transitively through reqwest's rustls stack. A passive certificate read would call it directly; nothing in this tree does |
| `x509-parser` | Specified for reading the peer certificate from that handshake. Not in the lockfile |
| `sqlx` | Postgres inventory and the finding set that drift compares |
| `axum` | Localhost API |
| `semver` | In the lockfile via `rustc_version`, not used to compare product versions. The matcher uses dotted integers and refuses pre-release text, which fails closed |
| `tracing` | In the lockfile via dependencies. This tree writes operator errors to stderr and does not log secrets |
| `thiserror` | Library errors |
| `anyhow` | CLI error path |

`unsafe_code` is forbidden at the workspace. Child processes are spawned with an argument array and an empty environment plus `PATH`. Oxidian never builds a shell string.

## Scope policy

`ScopePolicy` wraps a compiled `Allowlist`. Callers consult it before resolving a name, opening a socket, or spawning naabu or nmap.

Admission rules:

- A domain matches when it equals a listed name or is a subdomain across a dot boundary. `example.com` admits `www.example.com` and rejects `notexample.com` and `example.com.evil.test`.
- An address matches when it is contained by a listed CIDR. A nested network matches when it is fully contained. A wider network does not. Prefix length 0 is rejected at compile time.
- Anything that is not a domain, an address, or a CIDR is invalid and rejected.

Special-use addresses are not implicit targets. They are admitted only when a listed CIDR contains them:

| Kind | Addresses |
| --- | --- |
| RFC1918 | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| Loopback | `127.0.0.0/8`, `::1` |
| Cloud metadata | `169.254.169.254`, `169.254.169.253`, `100.100.100.200`, `fd00:ec2::254` |

IPv4-mapped IPv6 is classified as the embedded IPv4 address. Classification does not admit the mapped form; the allowlist still has to contain the address that was actually returned.

### DNS rebinding

Resolve first. Do not connect to a name.

1. Reject the name unless `ScopePolicy` admits it. Do not query DNS for a name outside the allowlist.
2. Resolve with `hickory-resolver` (system resolver configuration).
3. Keep a resolved address only when it falls in an allowlisted CIDR.
4. A connect, when one is required, uses `ScopePolicy::validated_socket`. The function returns a `SocketAddr` for the first resolved address that the allowlist contains. It returns nothing when every answer is outside the CIDRs, including metadata and RFC1918 answers that were not explicitly listed. It does not open a socket and it does not substitute an address the resolver did not return.

Discovery implements steps 1–3 with `gate_name` and `classify_addresses`, and stores only the admitted addresses. `validated_socket` is the step-4 gate for any later connect. The active scan path does not connect to DNS answers: it probes the allowlisted CIDRs themselves, and only when the allowlist has at least one CIDR.

## Discovery and read-only fingerprinting

Discovery is passive. `oxidian-discovery` does not open a scan against a port.

- **Certificate transparency.** `reqwest` with rustls reads crt.sh (the URL is config). Names that fail the allowlist are dropped. `discovery.max_names` caps how many names are kept (1–10000, default 200). The HTTP client timeout is 30 seconds and the body cap is 8 MiB.
- **DNS.** `hickory-resolver` runs only after the name is admitted. Answers are split into admitted and dropped. Dropped answers are counted and discarded.
- **Bounds.** v1 walks domains one at a time. The name cap and the HTTP timeout are the bounds. A later probe must keep a concurrency cap and a per-connect timeout; it must not grow unbounded fan-out.

Fingerprinting is read-only metadata. It runs only after the scope gate accepts the target address.

| Source | What is kept | In this tree |
| --- | --- | --- |
| TLS | Peer certificate subject, issuer, and SAN via `tokio-rustls` and `x509-parser`. No custom cipher games | Not linked. Specified above |
| HTTP | Status line and server header via `reqwest` with rustls. No authentication, no request bodies | Not a separate probe. crt.sh and the vulnerability feeds use the same HTTP stack |
| Banner | A short service banner stored on `Service.banner` | The column exists. nmap `-sV` fills product and version |
| nmap XML | Local `nmap -sV` XML, TCP connect (`-sT`), no NSE scripts | `oxidian-scan` parses XML and drops rows the allowlist rejects. `scan` spawns nmap only after `active_targets` accepts a CIDR. Fixture tests parse XML and do not run a scan |

`scan --dry-run` prints those CIDRs and the configured ports, then exits. It does not look up naabu or nmap and it does not open a socket. A domain-only allowlist is still an error, so a dry run cannot be used to skip the CIDR rule.

naabu, when a real scan is requested, is a TCP connect scan (`-scan-type c`) with an argument array. Tool stdout is capped at 32 MiB. Parsed rows pass through the allowlist again.

## Vulnerability intelligence and matching

Three public feeds. None of them are scan targets, and none of them can widen the allowlist.

| Feed | Priority | Contract | In this tree |
| --- | --- | --- | --- |
| CISA KEV | Critical. A KEV hit outranks EPSS and CVSS and raises severity to at least high | Full catalog download into the local cache | `sync` downloads and stores `kev.json` |
| NVD API 2.0 | Version ranges | Incremental pull of CVE documents. CPE 2.3 version ranges become bounded `VersionRange` values. An optional `OXIDIAN_NVD_API_KEY` is read from the environment and is not written to the TOML file or to logs | The client builds a one-CVE URL and parses one CVE document. It does not page the catalog |
| FIRST EPSS | Prioritization only | Scores in `[0, 1]` used as a sort key | `sync` stores one page, capped by `intel.epss_limit` (1–1000) |

Matching (`oxidian-match`):

- Product strings are compared after stripping non-alphanumeric characters and lowercasing, and only by full equality. `http` is not a product.
- A version is dotted integers. Pre-release suffixes do not parse, so they do not match. A range with neither bound does not match. Unbounded "all versions" rows are dropped.
- Rank score is `1000` when the CVE is in KEV, plus EPSS scaled to 0–100, plus CVSS (0–10). Sort by that score, then by CVE id.

### Confidence tier

A range match is not proof that the installed build is missing a fix. The matcher records one of two tiers:

| Tier | Meaning |
| --- | --- |
| `high` | The banner is the upstream project's version, taken from the service itself rather than a distro package revision |
| `verify_backport` | The banner identifies a distro-packaged daemon. Vendors backport fixes without bumping the upstream version. The row is a lead to verify, not a confirmed vulnerable install |

v1 stores KEV, EPSS, and CVSS on each finding and ranks in that order. The tier is not yet a column on `findings`. Until it is, treat a version-range hit on a packaged daemon as `verify_backport`.

## Drift

`oxidian-store` is the sqlx inventory. Assets, services, and findings are upserted. `report` reads findings through that store when `OXIDIAN_DATABASE_URL` is set.

Drift identity is `cve_id`, asset name, port, and protocol. Against the previous snapshot:

- **added** — identity present only in the current set
- **removed** — identity present only in the previous set
- **changed** — same identity, different product, version, or severity

Rows whose address or asset name fails the current `ScopePolicy` are dropped before the diff, so a tightened allowlist cannot keep publishing an out-of-scope finding. The snapshot file is `report-snapshot.json` under `intel.cache_dir`. `report` writes it only after a real inventory read. With no database URL, `--diff` does not compare an empty set to the saved snapshot and does not delete that snapshot.

A later schema can store one row set per run and diff in SQL. The identity above is the contract for that diff.

## CLI

| Command | Behavior |
| --- | --- |
| `init [--path oxidian.toml]` | Writes the starter file (documentation ranges only). Refuses to overwrite |
| `scope-check --config oxidian.toml <domain, ip, or cidr>` | Prints `in scope` or exits non-zero with the reason. Uses `ScopePolicy` |
| `discover --config oxidian.toml` | Passive CT and DNS |
| `scan --config oxidian.toml` | naabu, then `nmap -sV`, against allowlisted CIDRs |
| `scan --config oxidian.toml --dry-run` | Prints the plan. No sockets, no child processes |
| `sync --config oxidian.toml` | KEV and one EPSS page. Same work as `intel sync` |
| `intel sync --config oxidian.toml` | Kept so existing invocations still run |
| `report --config oxidian.toml [--diff] [--format json\|text]` | Inventory report. `--diff` adds the drift section. Default format is JSON |
| `serve --config oxidian.toml` | Localhost API. Requires `OXIDIAN_API_TOKEN` and `OXIDIAN_DATABASE_URL` |

Secrets stay in the environment: `OXIDIAN_API_TOKEN`, `OXIDIAN_DATABASE_URL`, `OXIDIAN_WEBHOOK_URL`, `OXIDIAN_NVD_API_KEY`. The TOML file rejects unknown fields. Example names in `examples/lab.toml` and in `init` are `example.com` and `192.0.2.0/24` (RFC 2606 and RFC 5737).

## Tests that lock the scope gate

Unit tests on `ScopePolicy` cover:

- domain suffix matching, including the dot-boundary rejection of `notexample.com`
- CIDR containment of an address and of a nested network, and rejection of a wider network
- out-of-scope names, addresses, and empty resolver answers
- RFC1918, loopback, and cloud-metadata rejection, and admission when those CIDRs are listed explicitly
- a resolver answer that mixes a metadata address with an allowlisted address: `validated_socket` returns only the allowlisted `SocketAddr`
