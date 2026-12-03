# Post-quantum TLS check for public AWS endpoints

A small Bash script that asks public AWS endpoints one question: **if my client offers a post-quantum key exchange, does the server pick it?**

For each endpoint it opens one TLS handshake with `openssl s_client`, offering the hybrid group `X25519MLKEM768` first and classical `X25519` as a fallback, and records what the server chose. It sends no request, uses no credentials and calls no AWS API. You do not need an AWS account, and it costs nothing.

## Requirements

- **OpenSSL 3.5 or newer** (the first release with ML-KEM in TLS)
- Bash and coreutils (`timeout`, `sed`, `grep`)

Check that your OpenSSL can offer the hybrid group:

```bash
openssl version
openssl list -tls-groups | tr ':' '\n' | grep X25519MLKEM768
```

If nothing shows up, upgrade OpenSSL first.

## How to run

```bash
./test-pqc.sh              # writes to ./results
./test-pqc.sh my-folder    # or to another folder
```

It takes about 30 seconds (10 of them waiting on a timeout control) and writes two files: `pqc-<UTC time>.md`, a Markdown table, and `pqc-<UTC time>.csv`, the same data.

It tests 26 regional services in `sa-east-1` and `us-east-1`, plus 4 global endpoints (IAM, STS, Route 53, CloudFront's API): 56 hosts in total, plus 3 control cases.

## How to read the output

| Status | Meaning |
|---|---|
| `PQ` | The server chose a group with ML-KEM (`X25519MLKEM768`) |
| `NO_PQ` | The handshake worked, but with a classical key exchange (usually `X25519`) |
| `DNS_FAIL` | The name did not resolve |
| `TIMEOUT` | No answer in 10 seconds |
| `CONN_FAIL` | The TCP connection failed |
| `TLS_FAIL` | It connected, but the handshake did not finish |

The three control cases prove the script can say "no":

- STS in `us-east-1` offered **only** X25519: must be `NO_PQ`
- `does-not-exist.invalid` (a reserved name that never resolves): must be `DNS_FAIL`
- `192.0.2.1` (a documentation address that is never routed): must be `TIMEOUT`

If the controls do not come out like this, do not trust the rest of the run.

To check one host by hand:

```bash
openssl s_client -connect s3.sa-east-1.amazonaws.com:443 \
  -servername s3.sa-east-1.amazonaws.com \
  -groups X25519MLKEM768:X25519 </dev/null 2>&1 \
  | grep -E "^Protocol|Negotiated TLS1.3 group|Temp Key"
```

`Negotiated TLS1.3 group: X25519MLKEM768` means post-quantum hybrid. A classical result shows up on a different line, for example `Peer Temp Key: X25519, 253 bits`, so look for both.

## Sample result

[`results/pqc-20261203T140158Z.md`](results/pqc-20261203T140158Z.md): a run from December 3, 2026, 14:01 UTC, with OpenSSL 3.6.5. 46 of 56 endpoints chose `X25519MLKEM768`; 10 stayed classical (Lambda, Cognito User Pools, Athena, Glue and Bedrock Runtime, in both regions). Your result may differ.

## Limits

- **It is only a handshake.** It shows what the server accepts when the client offers ML-KEM. It does not show what your app, SDK or CLI offers, and it says nothing about data at rest or about certificates (they were RSA 2048 in the sample run).
- **Public endpoints only**, by their standard names. No VPC endpoints, FIPS or dual-stack endpoints, and no resources you own (ALB, NLB, CloudFront distributions, API Gateway APIs).
- **One client, one network, one moment.** Each name resolves to several IP addresses and the script reaches one of them. AWS keeps updating its fleet, so results can change any day.
- The script relies on OpenSSL's text output, which can change between versions and systems.

For what AWS officially claims, see its [Post-Quantum Confidentiality Readiness](https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/) page.

## Contributing

If you run it from another country, network or OpenSSL version, opening an issue with your result is very welcome.

## Related

[pqc-brasil](https://github.com/alan-veras/pqc-brasil): a weekly dashboard of post-quantum TLS on Brazilian sites ([live page](https://alan-veras.github.io/pqc-brasil/)).
