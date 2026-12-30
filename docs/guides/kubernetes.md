# Kubernetes under your own name

DNB can sign in to a Kubernetes cluster for your people. They use `kubectl` without a key or certificate of the cluster, and the cluster sees each of them under their own name.

It is off until you set it up. Without it, DNB only passes the connection on, and people sign in with what they have.

| | |
|---|---|
| Who it is, in the cluster | `dnb:alice@example.com`, with the groups you choose. AI agents: `dnb:agent:` and their id |
| What they may do | What the cluster allows these groups (RBAC), in the namespaces you choose |
| In the audit log | Every request: what was read, created, changed or deleted, where, and the answer |
| Recorded | Terminals and commands in containers (`kubectl exec`, `attach`, `cp`), as [for SSH](ssh-and-databases.md#recordings). You can [watch them live](ssh-and-databases.md#watch-a-running-session-and-end-it) |
| **Not** in there | The content that was sent, such as the text of a file for `kubectl apply`. The same reading request is noted once a minute |

## Set it up

You need to be an administrator of the cluster, and the app's owner or a security admin in DNB, signed in with MFA recently.

1. In the cluster, create an account for DNB. It may do one thing: act for people, in the groups you name.

   ```yaml
   apiVersion: v1
   kind: Namespace
   metadata: { name: dnb }
   ---
   apiVersion: v1
   kind: ServiceAccount
   metadata: { name: dnb, namespace: dnb }
   ---
   apiVersion: v1
   kind: Secret
   metadata:
     name: dnb-token
     namespace: dnb
     annotations: { kubernetes.io/service-account.name: dnb }
   type: kubernetes.io/service-account-token
   ---
   apiVersion: rbac.authorization.k8s.io/v1
   kind: ClusterRole
   metadata: { name: dnb-impersonate }
   rules:
     - { apiGroups: [""], resources: [users], verbs: [impersonate] }
     - { apiGroups: [""], resources: [groups], verbs: [impersonate], resourceNames: ["dnb:developers"] }
   ---
   apiVersion: rbac.authorization.k8s.io/v1
   kind: ClusterRoleBinding
   metadata: { name: dnb-impersonate }
   roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: dnb-impersonate }
   subjects: [{ kind: ServiceAccount, name: dnb, namespace: dnb }]
   ```

   Keep `resourceNames`. Without it, DNB's token could act as an administrator of the cluster.

   Guard this token like an administrator's all the same. `resourceNames` limits the groups, not the users: whoever holds the token can act as any user the cluster gives rights to by name, such as `system:kube-controller-manager`. DNB itself only ever uses it for the person's email address and the groups you enter. An admission rule in the cluster can limit it further.

2. Say what the group may do, for example change things in the namespace `web`:

   ```bash
   kubectl create rolebinding dnb-developers -n web --clusterrole=edit --group=dnb:developers
   ```

3. Read the token and the certificate:

   ```bash
   kubectl get secret dnb-token -n dnb -o jsonpath='{.data.token}' | base64 -d
   kubectl get secret dnb-token -n dnb -o jsonpath='{.data.ca\.crt}' | base64 -d
   ```

4. In DNB, publish the cluster as an app of type *Kubernetes*, with the address and port of its API as the connector sees them, and open it.
5. Under **Sign-in by DNB**, choose **Set up**. Enter the group, the token and the certificate, and namespaces if you want to limit them here as well. If the address is not in the cluster's certificate, enter a name that is, such as `kubernetes`.
6. Choose **Test sign-in**.

For people with different rights, publish the cluster twice with different groups.

## Use it

Run the `dnb connect` command from the portal, then:

```bash
kubectl --kubeconfig /dev/null --server http://127.0.0.1:16443 get pods -n web
```

To save typing, add it to your configuration once, and choose it with `kubectl config use-context dnb`:

```bash
kubectl config set-cluster dnb --server=http://127.0.0.1:16443
kubectl config set-context dnb --cluster=dnb
```

`http` is right here: it is the way to the `dnb` program on your own computer, and from there on everything is encrypted.

## What does not work

- **`kubectl port-forward` and `kubectl proxy` to pods and services.** They would lead past DNB. Publish the service as an app of its own.
- **`kubectl create token`.** Such a token works without DNB. People who may create Secrets (the role `edit` allows it) can still make a lasting token; if that matters, use a role of your own without that right.
- **Holding back every request until a colleague watches.** [Somebody has to watch](ssh-and-databases.md#somebody-has-to-watch) makes `kubectl exec` and `kubectl attach` wait. Other requests, such as `kubectl delete`, go through at once and are in the audit log.
- **`kubectl exec` with an old kubectl.** It needs kubectl 1.31 or newer and a cluster with 1.30 or newer; the older way can't be recorded.

## If something doesn't work

| You see | Do this |
|---|---|
| *The cluster does not accept the token* | Read the token again. Does the service account still exist? |
| *… cannot impersonate resource "groups"* | The group in DNB is not in `resourceNames` |
| *… is forbidden: User "dnb:alice@…" cannot …* | The cluster says no: the group needs a RoleBinding for this |
| *Only these namespaces are open to you* | Add `-n` and one of the names |
| *The cluster could not be reached* | The audit log says why, under *DNB could not sign in to an app*. Often it is the name in the certificate |
