# cert-manager-webhook-httpnet

An [ACME DNS01 solver](https://cert-manager.io/docs/configuration/acme/dns01/)
[webhook](https://cert-manager.io/docs/configuration/acme/dns01/webhook/) for
[cert-manager](https://cert-manager.io) that manages the challenge TXT records
via the [http.net](https://www.http.net/) DNS API (the API is compatible with
hosting.de, so both providers work).

cert-manager calls the webhook to present and clean up the
`_acme-challenge` TXT records during certificate issuance. The webhook talks
to the http.net DNS API (`https://partner.http.net/api/dns/v1/json`) using
an API token stored in a Kubernetes Secret.

## How it works

- The solver is registered under the group name `httpnet.sekuraz.net`
  (configurable in the chart values) with the solver name `httpnet`.
- On `Present` it looks up the zone containing the challenge domain, adds
  the TXT record and tolerates duplicates (re-Present is a no-op).
- On `CleanUp` it deletes the TXT record and tolerates an already deleted
  record.
- The API token is read from a Secret in the namespace the webhook runs in.
  The webhook's service account is granted read access to Secrets in that
  namespace only.

## Installation

The webhook is deployed with the Helm chart in
[deploy/httpnet-webhook](deploy/httpnet-webhook), see the
[chart README](deploy/httpnet-webhook/README.md) for all values:

```bash
helm install httpnet-webhook deploy/httpnet-webhook
```

Create the API token Secret in the namespace the webhook runs in:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: httpnet-credentials
  namespace: httpnet-webhook
stringData:
  token: "<http.net API token>"
```

Then reference the solver from an `Issuer` or `ClusterIssuer`:

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: example-issuer
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    privateKeySecretRef:
      name: example-issuer-account-key
    solvers:
      - dns01:
          webhook:
            groupName: httpnet.sekuraz.net
            solverName: httpnet
            config:
              secret: httpnet-credentials
              key: token
```

`config.secret` is the name of the token Secret in the webhook namespace
and `config.key` is the data key inside that Secret.

## Container image

The image is built and pushed to `ghcr.io/sekuraz/cert-manager-webhook-httpnet`
by the GitHub Actions workflow in
[.github/workflows/docker-build.yaml](.github/workflows/docker-build.yaml)
on every push. Locally it can be built with `make build` (podman).

## Development

The DNS01 provider conformance test suite runs against a real http.net
zone. Set up the credentials in `testdata/httpnet-solver/secret.yaml` (not
committed, see `.gitignore`) and run:

```bash
TEST_ZONE_NAME=example.com. make test
```

`make test` downloads the required kubebuilder test tools automatically.
Other useful targets: `make build` (container image) and
`make rendered-manifest.yaml` (render the Helm chart).

The `lego/` directory contains a copy of the
[hosting.de provider](https://github.com/go-acme/lego/tree/master/providers/dns)
from the [lego](https://github.com/go-acme/lego) library, adapted for
http.net (base URL) and kept in sync with upstream. The webhook's
`Present`/`CleanUp` logic in `main.go` mirrors the upstream provider.
