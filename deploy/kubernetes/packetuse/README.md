# packetuse: synthetic staging namespace

For synthetic transfers only: no customer traffic, no internet egress, no public
endpoint. Status, limits and test results: `docs/production/KUBERNETES.md`.

| File | Purpose |
|---|---|
| `namespace.yaml` | the namespace, Pod Security `baseline` |
| `create-secrets.sh` | generates all Secrets; prints no values, overwrites nothing |
| `values-staging.yaml` | test server and test Job on, every public range denied |

## Install

```bash
CTX=<context>
kubectl --context $CTX apply --server-side -f deploy/kubernetes/packetuse/namespace.yaml
KUBE_CONTEXT=$CTX ./deploy/kubernetes/packetuse/create-secrets.sh
helm template paqet deploy/helm/paqet -n packetuse \
  -f deploy/kubernetes/packetuse/values-staging.yaml --set testJob.enabled=false > /tmp/paqet.yaml
kubectl --context $CTX -n packetuse apply --server-side --dry-run=server -f /tmp/paqet.yaml
kubectl --context $CTX -n packetuse apply --server-side -f /tmp/paqet.yaml
```

Put cluster-specific values (for example `serviceMonitor.labels`) in a second `-f`
file outside the repository. Where Helm may store releases, use
`helm upgrade --install` and `helm test` instead of the template/apply pair.

Then render again without `--set testJob.enabled=false` and apply the Job. It
creates the staging account and moves data; the client pod restarts until the
account exists.

Under Pod Security `baseline` the server and client pods are rejected because
they add NET_RAW. Until the owner decides on that, only the test server and the
direct test Job can run:
`--set server.enabled=false,client.enabled=false,testJob.mode=direct`.

## Clean up

```bash
kubectl --context $CTX -n packetuse delete --ignore-not-found \
  deploy,job,svc,netpol,pdb,cm,sa,resourcequota,limitrange,servicemonitor,prometheusrule \
  -l app.kubernetes.io/instance=paqet
kubectl --context $CTX -n packetuse delete secret --ignore-not-found \
  paqet-server-secrets paqet-client-secrets paqet-transport-tls paqet-node-api
# Only when the namespace itself is no longer wanted (also deletes any state PVC):
kubectl --context $CTX delete namespace packetuse
```
