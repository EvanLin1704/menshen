[繁體中文](../03-certificates.md) | English

# 03 Certificates

[Contents](README.md) · [Previous](02-hosts.md) · [Next: Security and WAF](04-security.md)

## Request a certificate from a host (recommended)

The quickest way is to request the certificate directly from the host. Open **Proxy hosts** (or redirection or 404 hosts), add or edit a host and go to the **TLS** tab. Under "Certificate", choose **Request a new Let’s Encrypt certificate**, then click **Save**.

- The certificate is requested for the domains of this host and named after the first domain. Once issued, it is applied to the host automatically. When you add a host, "Force SSL" and HTTP/3 are turned on by default.
- The first time, the dialog fills in the email address of your account. By saving, you accept the Let's Encrypt Subscriber Agreement. The email address and the time of acceptance are stored in **Settings → ACME** and used for later certificates. Only administrators can write this setting; operators must ask an administrator to set it first.
- HTTP-01 is used by default. If you need a wildcard domain, or port 80 cannot be reached from the internet, turn on "Use a DNS challenge (Cloudflare)" and select a DNS credential.
- During the request, the dialog shows how many seconds have passed; it usually takes less than a minute. If the request fails, the dialog stays open and shows the error from the certificate authority. Fix the problem and save again to retry the same certificate, or select "None — HTTP only" to save the host first.

## Request or upload on the Certificates page

The **Certificates** page has all functions: wildcard certificates and certificates shared by several hosts, uploads of custom certificates and client CAs, and DNS credentials. Click **Add certificate**, choose a method, fill in the form and submit it. Certificates requested here are not assigned to a host automatically; select the certificate on the TLS tab of the host and save.

The ACME email address, the certificate authority (default: the Let's Encrypt production environment) and the key type (default ECDSA P-256; also P-384, RSA 2048 or RSA 4096) are in **Settings → ACME**. For a test CA or private CA, you can also set an ACME directory URL, an optional profile and a CA bundle under `/data/`. The certificate authority decides which profiles are available.

## Let's Encrypt HTTP-01

Choose HTTP-01 and enter the name, the domains and the key type. The public DNS of every domain must point to an address that reaches this proxy, and **public TCP port 80** must be forwarded to port 80 of the container. Without this, HTTP-01 cannot be completed.

The challenge files are served from `/data/acme/webroot`. Forced HTTPS and CrowdSec blocks do not affect `/.well-known/acme-challenge/`. HTTP-01 does not support wildcard certificates. Check both the A and AAAA records, so that traffic does not go to another server that cannot answer the challenge.

## Cloudflare DNS-01

Use DNS-01 if you need a wildcard or cannot open public port 80. The interface and the server currently support only **Cloudflare**; the other DNS providers of lego are not integrated.

1. On the DNS credentials page under **Certificates**, create a credential with a name, Cloudflare as the provider and an API token. The token needs the **Zone:Read** and **DNS:Edit** permissions for the target zone.
2. You can test the token first. The test confirms only that the token is active. It cannot guarantee that the token has DNS permissions for every target domain.
3. Go back to the certificate request, choose DNS-01, select the credential, enter the domains and submit. If you need the root domain, list it separately from the wildcard.

The token is stored encrypted. The API does not return it, and it is not passed to lego. The process is as follows: Menshen finds the zone through the Cloudflare API and creates the `_acme-challenge` TXT record. It always waits **30 seconds** before each domain is validated by the certificate authority, and then deletes the records it created. Menshen and lego do not look up the challenge record in DNS themselves and do not follow CNAMEs.

DNS-01 does not need website traffic through public port 80 or a direct connection to the Cloudflare DNS servers. Menshen must still be able to reach the ACME server and the Cloudflare API over HTTPS, and resolve their host names through the system DNS. The root domain and the wildcard are validated separately, so a request can take more than a minute.

## Custom certificates and client CAs

Choose the custom certificate upload and provide the PEM certificate, the matching unencrypted private key and, optionally, the certificate chain. The server checks the key pair, the SANs and the validity period. The key of a server certificate must be one of the types listed above. Your browser reads the files into the fields first; the PEM fields are cleared after you submit. You can download the public chain from the certificate details; the download does not include the private key.

For mTLS, choose the client CA upload and provide only the CA certificate and an optional chain, **not the private key of the CA**. A CA is not limited to the key types above. The server checks the CA constraints, the chain signatures and the validity period; keys of other types are shown as "—". After you select this CA in a proxy host or in **Security settings → Admin access**, HTTPS clients must present a trusted client certificate. Uploading a CA does not issue client certificates for you.

## Renewal and replacement

lego handles ARI for ACME renewals. Menshen checks for due renewals when it starts and then about once a day. The certificate details show the next check, the last attempt, the renewal time and the error. You can also renew manually. nginx is reloaded after a successful renewal. If a renewal fails, read the detailed error and the events under **Notifications**; do not just check that the certificate file still exists.

Custom certificates are not renewed through ACME automatically. Replace them yourself, or request a new ACME certificate and assign it to the host. You cannot delete a certificate that is in use; first change all hosts and the admin host setting that refer to it. A certificate with less than seven days left and a failed renewal both create notification events; whether you receive them depends on your notification channels and routing.
