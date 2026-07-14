# External Proxy

Simple external proxy server for k8s. It implements reverse proxy and tls termination on edge server outside k8s cluster but using k8s annotations for configuration.

Turbologo fork of [egor-lukin/external-proxy](https://github.com/egor-lukin/external-proxy), adding:

- **multiple namespaces** — `--kubeNamespace` takes a comma-separated list;
- **cross-namespace certificate lookup** — when the annotated ingress carries no certificate (e.g. a mergeable-ingress minion), the certificate is resolved through any watched ingress serving the same host via its `spec.tls.secretName`;
- **default certificate fallback** — `--defaultCertSecret=namespace/name` (e.g. the nginx-ingress default server certificate) is served for domains with no certificate anywhere; without it such domains are skipped instead of being written with empty cert files;
- `$KUBECONFIG` is honored (falls back to `$HOME/.kube/config`).

## Install

```sh
curl -L https://github.com/turbologo/external-proxy/releases/download/v0.1.0/external-proxy -o external-proxy
sudo mv external-proxy /usr/local/bin/external-proxy 
sudo chmod +x /usr/local/bin/external-proxy
```

## Usage

- Run proxy

``` sh
external-proxy run --certsPath=certsPath --kubeNamespace=website-builder,turbologo --defaultCertSecret=nginx-ingress/default-server-cert --interval=10s --nginxSettingsPath=/etc/nginx/sites-enabled
```

- Configuration

For setup simple https reverse proxy for custom route implement next steps:

1. Create k8s ingress with specific annotations

``` yaml
external-proxy/domain: example.com,
external-proxy/server-snippets: |
 server {
    listen 443 ssl;
    server_name example.com;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_certificate {{ .CertsPath }}/example.com.crt;
    ssl_certificate_key {{ .CertsPath }}/example.com.key;

    location / {
        proxy_http_version 1.1;
        proxy_ssl_server_name on;
        proxy_ssl_verify off;
        proxy_read_timeout     60;
        proxy_connect_timeout  60;
        keepalive_requests 8192;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_pass https://example.com:443;
    }
  }

```

2. Create k8s tls secret with specific annotaitions:

``` yaml
external-proxy/domain: example.com
```

The certificate for a domain is resolved in order:

1. the annotated ingress's own `spec.tls[].secretName`;
2. a `kubernetes.io/tls` secret annotated `external-proxy/domain: <domain>` in any watched namespace;
3. the `spec.tls[].secretName` of any watched ingress whose host matches the domain (the secret is read from that ingress's namespace);
4. the `--defaultCertSecret`, if set — otherwise the domain is skipped.

When several ingresses claim the same domain, the one with an issued certificate wins (then non-minions, then the newest).

Cert/key files are written as `<domain>.crt` / `<domain>.key`; wildcard domains drop the `*.` prefix (`*.example.site` → `example.site.crt`). Snippets can avoid hardcoding the convention with the template variables `{{ .CertFile }}`, `{{ .KeyFile }}`, `{{ .Domain }}` (besides `{{ .CertsPath }}`).

## Release

To create a new release and trigger the GitHub Actions workflow to build and upload the binary, create and push a git tag with the desired version. For example:

```sh
git tag v0.1.0
git push origin v0.1.0
```
