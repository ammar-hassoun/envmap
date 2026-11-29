# Roadmap

What is planned for DevOps EnvMap, in the order it is likely to arrive. This is
a statement of direction, not a promise of dates. To change the order, say what
you need in [Discussions](https://github.com/ammar-hassoun/envmap/discussions):
requests from people who run EnvMap move things up.

## Next

- **SAML sign-in**, beside Microsoft Entra ID and OpenID Connect.
- **EnvMap Move out of preview.** Moving a VM between Proxmox VE and ESXi is
  a preview today: a running Linux VM without stopping it, a powered-off VM
  without starting it. Next are runs on more real hosts, and a running
  Windows VM.
- **Recorded web sessions that reach more than one host**, for applications
  whose API or sign-in lives on a second name.
- **An easier first hour.** A live demo, a shorter first run, and a starting
  point for people who have no Kubernetes cluster.

## Later

- **Privileged Access:** command filtering, automatic credential rotation,
  break-glass access, and short-lived certificates for more than SSH.
- **An external database** as an option, so an installation can survive the
  loss of a node.
- **Writing where EnvMap only reads today**, where it is safe: re-running a
  pipeline, syncing a Flux application.
- **More languages** for the interface and the docs.

## Not planned

- **Replacing the tools EnvMap reads.** It is not a CI system, a metrics
  store or a GitOps controller, and it will keep linking back to them.
- **A hosted service that holds your credentials.** EnvMap runs where you run
  it.
- **Telemetry.** An installation sends nothing to anyone you did not
  configure.

## Done lately

- **0.7.79:** access requests approved by another person, sign-in with any
  OpenID Connect provider, and SSH sessions on certificates that last five
  minutes instead of stored keys.

Every release is listed, with its notes, on the
[releases page](https://github.com/ammar-hassoun/envmap/releases).
