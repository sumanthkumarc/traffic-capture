# Security model

This is the full reference for tcap's security boundary. For a one-paragraph
summary, see the [README](../../README.md#security).

The debug container shares the target pod's network namespace (and, with
`kubectl debug --target`, its PID namespace), so any process in the pod can
reach a loopback port. tcap treats every hop between its own processes as
untrusted.

## One child

tcap starts a single child process, ecapture, on both sources. No gor
process runs (the image holds no gor), so captured requests leave tcap only
through its own `--output` sinks.

## Loopback only

tcap's one listener, ecapture's event stream (`--ecapture-port`, on both
sources), binds `127.0.0.1`.

## Peer-verified listener

That listener accepts a connection only if the socket's other end is held
by the ecapture child tcap itself started: the peer socket's inode is
looked up in procfs (`net/tcp{,6}`) and searched for in that child's fd
table. Any other connection is closed before a byte is read and counted in
`foreignConns`. The check needs Linux procfs; on other platforms the first
connection is accepted, with a one-time warning, and `foreignConns` stays
`0`.

## Sinks only dial out

No output opens a listener: the file sink writes local files and the kafka
sink connects out to the brokers named in its URL. Credentials come only
from environment variables (`TCAP_KAFKA_SASL_USER`,
`TCAP_KAFKA_SASL_PASSWORD`): a credential in the URL (`user:pass@host`), or
an environment-only parameter given in the URL, is refused, so the startup
`tcap: output <url>` lines and every error show the URL as given and never
a secret. `sasl=` is refused without `tls=1`.

## Credential headers stripped

This is the single source of truth for which headers tcap strips. Every
other doc in this repo that mentions credential stripping links back here
instead of repeating the list.

The adapter drops these headers (any case, HTTP/2 and HTTP/1.1, both
sources) before a record is rendered, and counts each request that had at
least one in the adapter's `AuthRedacted` counter:

- `authorization`: the request's own credential (a Bearer/Basic token, or
  an AWS SigV4 signature).
- `proxy-authorization`: a credential for an HTTP proxy on the path.
- `x-amz-security-token`: the STS session token sent on every SigV4
  request signed with temporary credentials (DynamoDB, S3, SQS, STS, ...);
  with the access key id it is a usable credential until it expires.

Add more with `--strip-header` (repeatable), e.g. `--strip-header
x-api-key`; it adds to this list and never replaces it. The startup log
prints the effective list, names only
(`tcap: stripHeaders=authorization,proxy-authorization,x-amz-security-token`).
`tcap validate` reports any default-list header that got through
(`HasCredentialHeader`; `HasAuthorization` is a deprecated alias with the
same value, kept for one release). `tcap-decode` drops the three default
credential headers again, and the jsonl encoder refuses a record carrying
one, both defensively. The replayer must inject its own credentials; SigV4
traffic also needs re-signing (the replayer must sign each request, not
copy the captured signature headers).

**Nothing else is redacted:** cookies, API-key headers you did not name,
query strings and request bodies are kept as captured. Treat captured
files and topics as sensitive data and follow your data-classification
policy.

## Destination authority guard

On the TLS source with `--dst-host`, tcap drops every request whose
`Host`/`:authority` is not `--dst-host` or an `--allow-authority` name
(counted in `authMismatch`). `--allow-authority` only adds names: the
guard still refuses everything not named, so a shared IP never leaks
another service's requests.

## No captured data in logs

The stdout sink is refused unless `--allow-stdout-output` is passed, and a
file output cannot point at a device or a `/proc`/`/sys` path. ecapture's
own log lines go to tcap's stderr; its events go only to tcap's listener.
tcap's own log lines carry counts, ports, PIDs, destination IPs and the
output URLs, never request contents.

## Self limits

Before starting any child, tcap sets its own `oom_score_adj` to `1000`
(it is killed before the app under memory pressure), checks that its own
cgroup (the debug container's) is not the target's, checks that the pod
has at least `--mem-limit` + 256MiB free, and writes
`--cpu-limit`/`--mem-limit` into its own cgroup, which its children
inherit. Any failure refuses the run (exit `2`) unless `--allow-unlimited`.
A missing target cgroup is refused even then: ecapture would otherwise
disable its cgroup filter and capture every cgroup on the node.
