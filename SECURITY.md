# Security policy

VERA reads permissions and security logs; it never changes them. Reports of security problems in VERA itself are welcome.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the repository's **Security** tab, then **Report a vulnerability**. If the repository is private to you or that button is not there, email **rayyanxumair@gmail.com** with the subject *VERA security*. Do not open a public issue.
Please do not open a public issue. You will get an acknowledgement within 5 working days.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Older releases | No: upgrade to the latest |

## Verifying a download

Every release carries `SHA256SUMS`. When signed, it also carries `SHA256SUMS.sig` and `release-signing.pub.pem`:

```bash
sha256sum -c SHA256SUMS --ignore-missing
openssl dgst -sha256 -verify release-signing.pub.pem -signature SHA256SUMS.sig SHA256SUMS
```

Public repositories also publish build provenance: `gh attestation verify <file> --repo <owner>/<repo>`.
