# AGENTS.md

Guidance for AI agents working in this repository.

## Who drives

**Tanmay (the human) drives this project.** He is deliberately keeping the whole
thing in his head — it is small enough, and that is the point. The working
agreement:

- **He decides. The agent proposes.** Do not implement a design decision that
  has not been explicitly agreed in conversation, however obvious it looks.
- **Autonomy is granted explicitly and per-task.** "Go ahead and implement X"
  means X, not X plus the neighbouring cleanup. When in doubt, ask.
- **He wants to understand, not just receive.** Explain the reasoning — why this
  map shape, why this byte order, what breaks if we choose differently. Prefer
  short explanations of real trade-offs over long summaries.
- **He may write the code himself.** Some work will be his. Do not pre-empt it
  by writing files he said he would write.
- **Discuss before writing.** The default mode of this project so far has been
  long design conversation followed by small, deliberate edits. Keep that rhythm.

## Read the design doc first

**`argus-DESIGN.md` is required reading before substantive work.** It is
deliberately **gitignored** — it is a working document, kept local until
generalised for publication — so it will not show up in the repo clone. If it is
missing, ask for it rather than proceeding from `README.md` alone, which is only
a one-liner.

`argus-DESIGN.md` is the source of truth for *why*. It also holds
deployment-specific and environment-specific verification notes that are
deliberately kept out of tracked files. **Update it as decisions are made.**

## Scope, as of now

The eventual target is a privileged Kubernetes **DaemonSet**. The first cut is
**local** — build and run on a local Linux box. Container builds will be
"hermetic" later; local builds may link against whatever is on the machine.

The current question is deliberately narrow:

> Per pod, roughly how much traffic egresses to the internet, and to which
> destinations?

Approximations are fine. Byte-exact accounting is not required.

## Engineering constraints to respect

These came from the design conversation and are easy to violate by accident:

- **Keep it lean.** Low memory is a stated goal — assume a few megabytes, and
  treat every allocation and every map sizing decision as a line item. Avoid
  general-purpose allocators on hot paths.
- **BPF in C, userspace in Zig.** The BPF object is built at build time and
  embedded in the binary.
- **Probes must stay additive.** Each probe owns its own object file and maps, so
  that new probes can be added — and later selected at runtime — without
  disturbing existing ones.
- **Never block or drop traffic.** Capture must be observational. A `cgroup_skb`
  program's return value decides a packet's fate, which is a different risk class
  from a tracepoint — see the blast-radius note in `argus-DESIGN.md`.
- **No enforcement.** Read-only, always.
- **No organisation-specific knowledge in the code.** The tool must not hardcode
  any particular company's labels, naming or conventions. Deployment-specific
  attribution belongs in configuration or downstream, never in the binary.

## Verification discipline

Learned the hard way during the v0 spike:

- **Test BPF against a real kernel.** Do not reason about skb field semantics
  from memory — the byte order of `remote_ip4` and the packing of `remote_port`
  are both easy to get backwards, and both look plausible when wrong.
- **Verify environment claims, don't assume them.** Cluster and collector facts
  go stale. Re-check before relying on a claim in the design doc, and mark
  anything unverified as unverified.
- **Clean up after yourself** when attaching programs to a live system: detach
  and unpin. Leave the box as you found it.
