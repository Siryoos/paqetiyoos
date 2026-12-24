# Rollback on Kubernetes

Roll back when a new version is not Ready within 2 minutes, when
PaqetServerNotReady, PaqetClientNotReady or PaqetRestartLoop fires after a
change, or when the test Job fails.

A server restart cuts every tunnel on it: `Recreate` stops the old pod first,
it drains for up to 10 s, and clients then reconnect or are restarted.

## With Helm release storage

```bash
helm --kube-context $CTX -n packetuse history paqet
helm --kube-context $CTX -n packetuse rollback paqet <revision> --wait --timeout 3m
helm --kube-context $CTX -n packetuse test paqet
```

## Rendered manifests (no Helm storage)

Re-apply the previous commit, which also restores ConfigMaps:

```bash
git worktree add /tmp/paqet-prev <previous commit>
helm template paqet /tmp/paqet-prev/deploy/helm/paqet -n packetuse -f <values> |
  kubectl --context $CTX -n packetuse apply --server-side -f -
kubectl --context $CTX -n packetuse rollout status deploy/paqet-server --timeout=3m
```

`kubectl rollout undo deploy/paqet-server` is faster but restores only the pod
template. The configuration lives in a ConfigMap, so use it only when nothing but
the image or resources changed.

## What does not roll back

- **Account state.** With a PVC, the older binary must understand the state
  directory. If it does not, treat it as lost state: a new epoch starts and the
  platform re-pushes every account (`NODE-API.md`, section 6). Never restore an old
  copy of the directory under the same epoch: counters would go backwards.
- **Transport TLS.** Both ends must agree. Roll back clients and server together.
- **Secrets.** They are outside the chart and are not touched.

Tested so far: `kubectl rollout undo` on the test server only (1.4 s). The Helm
and server procedures above have not been exercised.
