# Reading SSDF from another host

A consumer on another host, such as a service that reads the topology tools,
connects through a TLS proxy. No code or auth change is needed.

## What the server does and does not check

- **The server does not look at where a call comes from.** `local_only` is a
  flag on the token, not a test of the caller's address. It is your statement
  that the token holder drives no hosted model
  ([token format](../services/mcp-query/infra/tokens.README.md)).
- **A proxy on the same host makes every remote caller look local.** The server
  sees only connections from `127.0.0.1`, and `ssdf.audit` records the token's
  principal, not an address. Anyone who reaches the proxy with a valid token is
  served. **The proxy is the only place to limit who can connect.**
- `MCP_ALLOWED_HOSTS` checks the `Host` header by name only (the port is
  ignored), and loopback names always pass. It guards against DNS rebinding and
  is not access control.
- So give a token `local_only` only if its holder's data stays on hardware you
  control. If it does not, do not give it a sovereign token at all.

## What the proxy must enforce

1. TLS, with a certificate the consumer verifies.
2. A source allow-list naming each consumer (or client certificates), plus a
   firewall that gives no other route to the server port.
3. `Authorization` passed through unchanged. The proxy must not add a token of
   its own, or everyone who reaches it inherits that token. Do not log the header.
4. The client's `Host` passed through, and unknown names dropped. Do not rewrite
   it to `localhost`, which passes the server's host check for any caller.
5. No requests with an `Origin` header (browsers).

Run the proxy on the same host as the server. A proxy elsewhere would send the
token and the data to the server unencrypted.

## Setup

Replace `ssdf.example.com`, the certificate paths and the consumer address
`192.0.2.10`.

Server environment. `MCP_BIND` defaults to `0.0.0.0`, which would leave a plain
HTTP port that skips the proxy.

```sh
MCP_BIND=127.0.0.1
MCP_PORT=30032
MCP_ALLOWED_HOSTS=ssdf.example.com:30443
MCP_TOKENS_FILE=/etc/ssdf-mcp/tokens.json
```

One token per consumer, limited to the tools it needs. Omitting
`--allowed-tools` grants every tool, including `run_sql`. Add the printed entry
to the tokens file and restart the server.

```sh
python -m ssdf_mcp_query.mint_token --principal topology-reader --local-only --days 90 \
    --allowed-tools get_entity,locate,neighbors,find_path,enforcement_points,topology_snapshot
```

nginx, for example in `/etc/nginx/conf.d/ssdf-mcp-remote.conf`:

```nginx
# Any other Host name is dropped.
server {
    listen 30443 ssl default_server;
    server_name _;
    ssl_certificate     /etc/nginx/ssdf/server.crt;
    ssl_certificate_key /etc/nginx/ssdf/server.key;
    return 444;
}

server {
    listen 30443 ssl;
    server_name ssdf.example.com;
    ssl_certificate     /etc/nginx/ssdf/server.crt;
    ssl_certificate_key /etc/nginx/ssdf/server.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    allow 192.0.2.10;
    deny  all;

    if ($http_origin) {
        return 403;
    }

    location / {
        proxy_pass http://127.0.0.1:30032;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }
}
```

The consumer connects to `https://ssdf.example.com:30443/mcp` and sends
`Authorization: Bearer <token>`.

## If you already run the shipped edge

[`infra/nginx/ssdf-mcp-query.conf`](../infra/nginx/ssdf-mcp-query.conf),
installed by `scripts/apply_mcp_edge.sh`, is already such a proxy. It has TLS,
rate limits and the `Host` and `Origin` gates, but **no source allow-list**: any
host that can reach port 30032 with a valid token is served. To restrict it, add
`allow` and `deny` lines to that file (listing every existing client too) or
firewall the port. The script overwrites the copy on the guest, so make the
change in the file you deploy from.
