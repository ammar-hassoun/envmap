# config-portal

Self-hosted DevOps control plane: GitOps config editing, cluster visibility and management, pipelines, security audit, logs and inventory, with Privileged Access for SSH, RDP and VNC sessions.

The chart installs the portal, its state volume and its Service, plus an Apache Guacamole sidecar for Privileged Access. It can also install an optional in-cluster Ollama model runtime for the assistant. Nothing in the chart describes your estate: projects, clusters, repositories, connections, users and credentials are entered in the running portal and stored on its volume, so a chart upgrade never overwrites them.

Chart `version` and `appVersion` both equal the EnvMap release. Requires Kubernetes `>=1.24.0-0`. The portal image is public, so no pull secret or registry login is needed for the default install.

Home: https://github.com/ammar-hassoun/envmap
Helm values reference: https://envmap.tech/docs/reference/helm/

To see every default with the reasoning from `values.yaml`:

```bash
helm show values oci://ghcr.io/ammar-hassoun/devops-portal-charts/config-portal
```

## Install

From the published OCI chart:

```bash
helm install envmap oci://ghcr.io/ammar-hassoun/devops-portal-charts/config-portal \
  --namespace envmap --create-namespace
```

With a values file holding your overrides (recommended for anything beyond a trial):

```bash
helm install envmap oci://ghcr.io/ammar-hassoun/devops-portal-charts/config-portal \
  --namespace envmap --create-namespace --values values.yaml
```

Pin a chart version with `--version <chart-version>` if you do not want the latest release. The chart version equals the EnvMap release version.

From a clone of the repository, the same install uses the chart source:

```bash
helm install envmap deploy/helm/config-portal --namespace envmap --create-namespace
```

Reach the portal through a port-forward until an Ingress is configured:

```bash
kubectl -n envmap port-forward svc/envmap-config-portal 8471:8471
```

Then open http://localhost:8471, create the first administrator and enrol an authenticator app. There is no default account and no default password. Put the portal behind TLS before anybody signs in: it holds git tokens, kubeconfigs and sealing keys, and passkeys only work over HTTPS.

## Upgrade

```bash
helm upgrade envmap oci://ghcr.io/ammar-hassoun/devops-portal-charts/config-portal \
  --namespace envmap --values values.yaml
```

From a clone of the repository:

```bash
helm upgrade envmap deploy/helm/config-portal --namespace envmap --values values.yaml
```

Add `--reuse-values` if you set values with `--set` at install time instead of using a values file. Leave `image.tag` empty unless you have a reason to pin it, so each chart upgrade moves the image with the chart and the portal can take its pre-upgrade database backup first.

## Values

Every key in `values.yaml`, in the order the file declares it. List entries from `values.yaml` are shown with their index (for example `ingress.hosts[0].host`); the parent list itself also has a row where a user replaces the whole list.

### Image

| Name | Default | What it does |
|---|---|---|
| `image.repository` | `ghcr.io/ammar-hassoun/devops-portal` | Repository of the portal image. Point it at your mirror on an air-gapped site. |
| `image.tag` | `""` | Image tag. Empty follows the chart `appVersion`; a pinned tag stays behind when the chart is upgraded. |
| `image.digest` | `""` | Pins the image to an exact digest, as `repository@digest`. Wins over `image.tag`; a digest-pinned install cannot use the one-click update. |
| `image.pullPolicy` | `IfNotPresent` | Pull policy of the portal container. |
| `imagePullSecrets` | `[]` | Pull secrets for a private registry or mirror, as a list of `name:` entries. Create the secret yourself and name it here. |

### Release checks

| Name | Default | What it does |
|---|---|---|
| `updateUrl` | `""` | Feed the portal reads to report when a newer release exists, such as a Helm chart repository `index.yaml`. Empty means no check and no network call. The portal never installs an update itself. |

### Replicas and names

| Name | Default | What it does |
|---|---|---|
| `replicaCount` | `1` | Number of portal replicas. With more than one, the chart adds required pod affinity on one node, because SQLite is not safe over a network filesystem; this adds capacity, not node-failure survival. |
| `strategy.type` | `Recreate` | Deployment strategy. `Recreate` stops the old pod before the new one starts; with more than one replica, `RollingUpdate` may be used. |
| `nameOverride` | `""` | Replaces the chart name in generated object names. |
| `fullnameOverride` | `""` | Replaces the full object name. Otherwise it is `<release>-config-portal`, or the release name alone when that already contains `config-portal`. |
| `serviceAccount.create` | `true` | Creates the ServiceAccount the pod runs as. |
| `serviceAccount.name` | `""` | Name of the ServiceAccount. Empty uses the full chart name, or `default` when `serviceAccount.create` is false. |
| `serviceAccount.annotations` | `{}` | Annotations on the ServiceAccount. |

### Storage

| Name | Default | What it does |
|---|---|---|
| `persistence.enabled` | `true` | Keeps portal state (database, git working copies, secret files) on a PersistentVolumeClaim. With `false` the data sits on an `emptyDir` and is lost on restart. |
| `persistence.size` | `8Gi` | Size of the PersistentVolumeClaim. Session recordings and Terraform state are what grow it. |
| `persistence.storageClass` | `""` | Storage class of the claim. Empty uses the cluster default. Name a local or block class, never a network filesystem: SQLite WAL is not safe over NFS. |
| `persistence.accessMode` | `ReadWriteOnce` | Access mode of the claim. One node at a time is what the database file requires. |
| `persistence.existingClaim` | `""` | Name of a PersistentVolumeClaim you created yourself. The chart then creates none. |
| `persistence.mountPath` | `/data` | Where the volume is mounted in the pod. It also becomes `PORTAL_DATA_DIR`. |

The claim the chart creates is annotated `helm.sh/resource-policy: keep`, so `helm uninstall` leaves it and your data in place.

### Service and ingress

| Name | Default | What it does |
|---|---|---|
| `service.type` | `ClusterIP` | Type of the Service in front of the pod. |
| `service.port` | `8471` | Port of the Service. The container always listens on 8471. |
| `service.annotations` | `{}` | Annotations on the Service. |
| `ingress.enabled` | `false` | Creates an Ingress for the Service. |
| `ingress.className` | `""` | The `ingressClassName`, such as `nginx`. |
| `ingress.annotations` | `{}` | Annotations on the Ingress, for example for an authenticating proxy in front of the portal. The portal has its own login with mandatory TOTP, but an authenticating proxy is worth adding if your ingress can. |
| `ingress.hosts` | one host, `portal.example.com`, path `/`, type `Prefix` | Hosts and paths the Ingress answers, as a list of entries with fields `ingress.hosts.host`, `ingress.hosts.paths`, `ingress.hosts.paths.path` and `ingress.hosts.paths.pathType`. Replace the example host. |
| `ingress.hosts[0].host` | `portal.example.com` | Host name of a host entry (field `ingress.hosts.host`). |
| `ingress.hosts[0].paths` | one path, `/` with type `Prefix` | Path entries for a host (field `ingress.hosts.paths`). |
| `ingress.hosts[0].paths[0].path` | `/` | Path of a path entry (field `ingress.hosts.paths.path`). |
| `ingress.hosts[0].paths[0].pathType` | `Prefix` | Path type of a path entry (field `ingress.hosts.paths.pathType`). |
| `ingress.tls` | `[]` | TLS entries, each with `hosts` and `secretName`. With the Ingress enabled, any entry here also turns the secure session cookie on. |

### Portal settings

| Name | Default | What it does |
|---|---|---|
| `portal.allowNetwork` | `true` | Lets the portal bind its Service address, a non-loopback bind. It must be true in a cluster; it exists so running the image locally cannot expose the portal by accident. |
| `portal.secretKey` | `""` | Sealing key that encrypts stored credentials and keys the audit chain, held in the chart Secret. Empty makes the portal generate a key file beside the database. Keep it stable and back it up: losing it makes stored credentials unreadable. |
| `portal.cookieSecure` | `false` | Marks the session cookie Secure so it refuses to travel in clear. False is not off: an Ingress with a TLS entry turns it on by itself. Set it true to force it on behind a TLS proxy the chart does not know about. |
| `portal.sessionHours` | `8` | Session lifetime in hours. |
| `portal.mode` | `full` | `full` is the whole product. `pam` is Privileged Access only: no Overview and no other area for anybody, with sign-in, users, roles and the audit log unchanged. |
| `portal.doctorClaudeCode` | `false` | Lets a person use their own Claude subscription as the 3D view doctor. The portal fetches Claude Code onto the data volume the first time it is needed, so the pod needs to reach Anthropic release and API hosts. |
| `portal.rootPath` | `""` | Path prefix when the portal is served under a sub-path, such as `/portal`. |
| `portal.brand.name` | `""` | Product name shown in the interface. Empty keeps the default brand. |
| `portal.brand.org` | `""` | Subtitle under the product name. |
| `portal.brand.short` | `""` | Issuer that authenticator apps show. Empty uses the product name. |
| `portal.extraEnv` | `[]` | Extra environment entries for the portal container, in Kubernetes `name` and `value` form, for any `PORTAL_*` variable without its own value. |
| `portal.extraEnvFrom` | `[]` | Extra `envFrom` sources, such as a Secret or ConfigMap you manage yourself. |

Generate a `portal.secretKey` with:

```bash
python3 -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

### The pod

| Name | Default | What it does |
|---|---|---|
| `resources.requests.cpu` | `100m` | CPU request of the portal container. |
| `resources.requests.memory` | `256Mi` | Memory request of the portal container. |
| `resources.limits.cpu` | `1` | CPU limit of the portal container. |
| `resources.limits.memory` | `1Gi` | Memory limit of the portal container. Raise it for a large estate: tens of clusters and several integrations need 2Gi to 4Gi. |
| `podSecurityContext.runAsNonRoot` | `true` | Requires the pod containers to run as a non-root user. |
| `podSecurityContext.runAsUser` | `10001` | User ID the pod runs as. |
| `podSecurityContext.runAsGroup` | `10001` | Group ID the pod runs as. |
| `podSecurityContext.fsGroup` | `10001` | Group that owns the mounted volumes, so the guacd sidecar can share the data volume with the portal. |
| `podSecurityContext.seccompProfile.type` | `RuntimeDefault` | Seccomp profile type of the pod. |
| `securityContext.readOnlyRootFilesystem` | `true` | Read-only root filesystem of the portal container. The image needs nothing writable beyond its data volume and `/tmp`. |
| `securityContext.allowPrivilegeEscalation` | `false` | Disallows privilege escalation in the portal container. |
| `securityContext.capabilities.drop[0]` | `ALL` | Capability dropped by the portal container, the `securityContext.capabilities.drop` list whose default is `["ALL"]`. |
| `probes.enabled` | `true` | Startup, liveness and readiness probes on `/healthz`. They say the process is serving, not that every cluster it watches answers. |
| `nodeSelector` | `{}` | Node selector for the portal pod. |
| `tolerations` | `[]` | Tolerations for the portal pod. |
| `affinity` | `{}` | Affinity rules for the portal pod. With more than one replica they sit beside the required pod affinity the chart adds. |
| `podAnnotations` | `{}` | Extra annotations on the pod template. The chart adds its own checksum annotation, so a settings change rolls the pod. |
| `podLabels` | `{}` | Extra labels on the pod template. |
| `priorityClassName` | `""` | Priority class of the portal pod. |

### Cluster access

The portal reads other clusters with kubeconfigs pasted into it, so it needs no RBAC of its own by default. The values below are opt-in.

| Name | Default | What it does |
|---|---|---|
| `rbac.createReadOnly` | `false` | Creates a read-only ClusterRole and binds it to the portal ServiceAccount, so the portal can read the cluster it runs in. Add that cluster in the UI with an in-cluster kubeconfig; turning this on does not add it by itself. |
| `rbac.selfUpdate` | `false` | Lets the portal update itself from its About page. Creates a Role that may `get` and `patch` exactly one object, this release own Deployment named in the Role, and nothing else. An in-place update moves the image but not the Helm release, so the next `helm upgrade` puts the old image back unless the chart is upgraded too. |

### The assistant

The in-portal assistant panel is hidden while it is being reworked. Set `PORTAL_ASSISTANT` through `portal.extraEnv` to bring it back; the values below configure its model side. Questions are answered by live queries against portal state, so a model is optional and only adds a written summary above each answer. Whatever an administrator saves in Settings wins over these chart values, and a chart upgrade never overwrites it.

| Name | Default | What it does |
|---|---|---|
| `assistant.enabled` | `true` | Configures the assistant model side, sent to the pod as `PORTAL_ASSISTANT_ENABLED`. With no model the answers are tables only. |
| `assistant.provider` | `""` | Model provider: `ollama`, `anthropic` or `openai`. Empty means no model. A key for a hosted provider is entered in Settings, not here. |
| `assistant.url` | `null` (empty) | Address of the provider. Empty with `ollama.enabled` points at the in-cluster Ollama Service this chart installs; set it to use a hosted model instead. |
| `assistant.model` | `""` | Model name. Empty uses `ollama.model` when the in-cluster runtime is used. |

### The Privileged Access gateway

| Name | Default | What it does |
|---|---|---|
| `guacd.enabled` | `true` | Runs Apache Guacamole `guacd` as a sidecar sharing the data volume, rendering RDP, VNC and recorded web sessions to the browser. SSH sessions do not need it. |
| `guacd.image.repository` | `guacamole/guacd` | Repository of the guacd sidecar image. |
| `guacd.image.tag` | `1.6.0` | Tag of the guacd sidecar image. |
| `guacd.image.pullPolicy` | `IfNotPresent` | Pull policy of the guacd sidecar. |
| `guacd.securityContext.allowPrivilegeEscalation` | `false` | Disallows privilege escalation in the guacd sidecar. |
| `guacd.securityContext.runAsNonRoot` | `true` | Requires the guacd sidecar to run as a non-root user. |
| `guacd.securityContext.readOnlyRootFilesystem` | `true` | Read-only root filesystem of the guacd sidecar. |
| `guacd.securityContext.capabilities.drop[0]` | `ALL` | Capability dropped by the guacd sidecar, the `guacd.securityContext.capabilities.drop` list whose default is `["ALL"]`. |
| `guacd.resources.requests.cpu` | `50m` | CPU request of the guacd sidecar. Idle it does nothing until a session opens. |
| `guacd.resources.requests.memory` | `64Mi` | Memory request of the guacd sidecar. |
| `guacd.resources.limits.memory` | `512Mi` | Memory limit of the guacd sidecar. |

The portal reaches guacd at `127.0.0.1:4822`. That address is changed only in Settings under Privileged Access, and only if you run guacd elsewhere. Because guacd is a sidecar, an image pull it cannot satisfy stops the whole pod: on a mirrored or air-gapped install, mirror this image or set `guacd.enabled: false`.

### The model runtime

| Name | Default | What it does |
|---|---|---|
| `ollama.enabled` | `false` | Runs Ollama as a second Deployment with its own Service, volume and NetworkPolicy, so the assistant can write summaries with no external provider. Set `assistant.provider: ollama` as well. |
| `ollama.image.repository` | `ollama/ollama` | Repository of the Ollama image. |
| `ollama.image.tag` | `0.40.17` | Tag of the Ollama image. |
| `ollama.image.pullPolicy` | `IfNotPresent` | Pull policy of the Ollama container. |
| `ollama.model` | `llama3.2:3b` | Model pulled after install and used by default. Swap it for a larger one where there is a GPU. |
| `ollama.pullOnInstall` | `true` | Runs a Job after install and upgrade that pulls the model, so the first question does not wait for the download. Turn it off to pull lazily on first use. |
| `ollama.networkPolicy.enabled` | `true` | Creates a NetworkPolicy that lets only this release pods reach Ollama. Ollama API has no sign-in, so without it any pod in the cluster could pull, replace or delete models. It needs a network plugin that enforces NetworkPolicy. |
| `ollama.service.type` | `ClusterIP` | Type of the Ollama Service. |
| `ollama.service.port` | `11434` | Port of the Ollama Service. |
| `ollama.persistence.enabled` | `true` | Gives the models their own volume, kept on uninstall like the portal data. |
| `ollama.persistence.size` | `20Gi` | Size of the Ollama PersistentVolumeClaim. |
| `ollama.persistence.storageClass` | `""` | Storage class of the Ollama claim. Empty uses the cluster default. A network filesystem is fine here because model files are read-only once written. |
| `ollama.persistence.accessMode` | `ReadWriteOnce` | Access mode of the Ollama claim. |
| `ollama.resources.requests.cpu` | `500m` | CPU request of the Ollama container. |
| `ollama.resources.requests.memory` | `4Gi` | Memory request of the Ollama container. A 3B model on CPU needs a few gigabytes. |
| `ollama.resources.limits.memory` | `8Gi` | Memory limit of the Ollama container. There is no CPU limit by default: a throttled model is a slow model. |
| `ollama.nodeSelector` | `{}` | Node selector for the Ollama pod, for example onto GPU nodes. |
| `ollama.tolerations` | `[]` | Tolerations for the Ollama pod. |
| `ollama.affinity` | `{}` | Affinity rules for the Ollama pod. |
| `ollama.podSecurityContext.runAsNonRoot` | `false` | The upstream Ollama image runs as root and writes `/root/.ollama`, so non-root is off for this pod. |
| `ollama.securityContext.readOnlyRootFilesystem` | `false` | Writable root filesystem of the Ollama container, as the upstream image requires. |
| `ollama.securityContext.allowPrivilegeEscalation` | `false` | Disallows privilege escalation in the Ollama container. |
| `ollama.securityContext.capabilities.drop[0]` | `ALL` | Capability dropped by the Ollama container, the `ollama.securityContext.capabilities.drop` list whose default is `["ALL"]`. |

A GPU is optional and makes generation faster only. Where GPU nodes exist, set `ollama.resources.limits."nvidia.com/gpu": 1` and a matching `ollama.nodeSelector`.

## Uninstall

```bash
helm uninstall envmap --namespace envmap
```

The PersistentVolumeClaims the chart creates carry `helm.sh/resource-policy: keep`, so uninstall leaves the portal data and the model cache in place. Delete the claims yourself when you mean to destroy that data.
