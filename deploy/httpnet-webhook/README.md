# httpnet-webhook Helm chart

Deploys the `cert-manager-webhook-httpnet` solver as an ACME DNS01 webhook
for [cert-manager](https://cert-manager.io). The chart creates the
Deployment, Service, APIService, RBAC rules and the self-signed serving
certificates for the webhook API.

## Access to the API token

The webhook reads the http.net API token from a Kubernetes Secret in the
namespace in which the webhook itself is running (the `POD_NAMESPACE` of
the webhook pod). Make sure the token Secret is created in that namespace.
By default, the chart grants the webhook's service account permission to
read Secrets in its own namespace only.

## Values

| Parameter | Description | Default |
|---|---|---|
| `groupName` | API group under which the webhook is registered. Set once by the webhook author, referenced in the Issuer config. | `httpnet.sekuraz.net` |
| `certManager.namespace` | Namespace in which cert-manager runs. | `cert-manager` |
| `certManager.serviceAccountName` | Service account of the cert-manager controller, granted access to the webhook APIService. | `cert-manager` |
| `replicaCount` | Number of webhook replicas. | `1` |
| `verbose` | Enable verbose (debug) logging. | `false` |
| `image.repository` | Webhook image repository. | `ghcr.io/sekuraz/cert-manager-webhook-httpnet` |
| `image.tag` | Webhook image tag. | `main` |
| `image.pullPolicy` | Image pull policy. | `IfNotPresent` |
| `nameOverride` / `fullnameOverride` | Override the chart name(s). | `""` |
| `service.type` | Service type for the webhook API. | `ClusterIP` |
| `service.port` | Service port. | `443` |
| `resources` | Container resource requests/limits. | `{}` |
| `nodeSelector` / `tolerations` / `affinity` | Standard pod scheduling options. | `{}` / `[]` / `{}` |

## Usage

Install the chart:

```bash
helm install httpnet-webhook deploy/httpnet-webhook
```

Create the token Secret in the namespace the webhook runs in:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: httpnet-credentials
  namespace: httpnet-webhook
stringData:
  token: "<http.net API token>"
```

Reference the solver from an `Issuer` or `ClusterIssuer`:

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

`config.secret` is the name of the token Secret in the webhook namespace,
`config.key` is the data key inside that Secret.
