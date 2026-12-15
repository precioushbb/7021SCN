# Task E: Compliance and Supply Chain

**Artifact:** Software Bill of Materials (SBOM), CycloneDX 1.6 JSON
**Target:** the containerised Task C/D Flask application, built from this folder's `Dockerfile`
**Framework:** NIST Secure Software Development Framework (SSDF), SP 800-218 v1.1
**Tools used:** Syft (SBOM generation), Trivy (vulnerability scanning), Cosign/Sigstore (keyless signing), Docker, GitHub Container Registry (GHCR), GitHub Actions and Codespaces

## 1. Files

| File | Purpose |
|---|---|
| `Dockerfile` | Defines the container image that is scanned to produce the SBOM |
| `.github/workflows/generate-sbom.yml` | CI pipeline: builds the image, generates the SBOM, scans it with Trivy and signs the SBOM with Cosign on every push to `main` |
| `sbom.json` (and `temp-target_latest_cyclonedx.json`) | The generated CycloneDX SBOM, 2,865 components |
| `sbom_json.bundle` | Sigstore/Cosign signature bundle binding the SBOM to the workflow run that produced it |
| `evidence/` | Screenshots from the manual and automated SBOM generation (see section 7) |

## 2. Why an SBOM Matters for the SSDF

The NIST SSDF is a set of outcome-based secure development practices. US federal software supplier
attestation is built on it. Three of its practices apply directly to this task:

- **PS.1:** protect the build from tampering.
- **PS.3.2:** keep provenance data for every component (the module labs refer to this as **PW.4**).
- **RV.1:** identify vulnerabilities on an ongoing basis.

An SBOM produced inside an automated pipeline, rather than written by hand, is the artifact that links all
three. Section 3 shows how it was produced, section 4 what it contains, and section 5 maps each piece of
this project's evidence to a specific SSDF practice, including where the evidence falls short.

## 3. Generating the SBOM

### 3.1 Manual generation (proof of concept)

Syft 1.57.2 was installed in the GitHub Codespace (Figures 8–9):

```bash
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin
syft version   # 1.57.2
```

It was then run against a locally built copy of the image. This confirmed the tool and output format
before anything was automated (Figure 1):

```bash
syft docker:task-e-target:latest -o cyclonedx-json=local-sbom.json
```

```
✓ Loaded image          task-e-target:latest
✓ Parsed image           sha256:759b1dfb4f73…   (digest truncated)
✓ Cataloged contents
   ├── Packages                [130 packages]
   ├── File metadata           [2,728 locations]
   ├── File digests            [2,728 files]
   └── Executables             [758 executables]
```

### 3.2 Building and pushing the target image

The image was built from the project's `Dockerfile`. It uses Task D's `python:3.9-slim` base, runs as the
non-root `secureuser` and installs from `requirements.txt`. All 13 build steps completed (Figure 2). The
container was confirmed to be serving the application (Figures 3–4) before the image was pushed to GHCR as
a stable, versioned artifact (Figures 5–7):

```bash
docker build -t my-flask-app:v1 .
docker login ghcr.io -u precioushbb
docker tag my-flask-app:v1 ghcr.io/precioushbb/my-flask-app:v1
docker push ghcr.io/precioushbb/my-flask-app:v1
```

### 3.3 Automating generation in CI

The manual run proves that the tool works. It does not prove compliance (section 5.1). The same process was
therefore moved into `.github/workflows/generate-sbom.yml` (Figure 10), so that a fresh SBOM is produced on
every push rather than depending on a developer remembering to run it:

```bash
git add .github/workflows/generate-sbom.yml
git commit -m "Automate SBOM generation for Task E"
git push
```

The run history for **"Task E - Supply Chain Audit (SBOM)"** (Figure 11) shows how the pipeline developed:

- early failed runs while the Dockerfile path and workflow syntax were fixed;
- a first successful "Audit run statement" run;
- the addition of a **Trivy scan** and a **Cosign signing** step;
- run #6, where Trivy **broke the build** on a critical OpenSSL CVE (Figures 12–13);
- run #7, which patched the base image (Figure 14);
- the final green **"task-e evidence json"** run (#8, commit `f166d55`).

## 4. What the SBOM Contains

`sbom.json` is a valid CycloneDX 1.6 document. It describes the image built in CI (`temp-target`, digest
`sha256:3e824f…`) and lists **2,865 components**. Most of these are file-level entries. The manual scan of
the same Dockerfile shows the split: **130 packages** (OS and Python) plus **2,728 files**. Each package
entry records its exact name, version, licence and package URL. For example (abridged):

```json
{
  "type": "library",
  "name": "flask",
  "version": "3.0.3",
  "licenses": [{ "license": { "id": "BSD-3-Clause" } }],
  "purl": "pkg:pypi/flask@3.0.3"
}
```

This one entry is enough to show that the image ships Flask 3.0.3 under a BSD-3-Clause licence, without
opening any source code. That is the lookup a security team needs when a CVE is disclosed against a
specific library version.

### 4.1 Image identity and tool versions

Three image names and two Syft versions appear in the evidence. They are explained here so that the
evidence is read consistently:

| Name | Where | What it is |
|---|---|---|
| `task-e-target:latest` | Section 3.1, Figure 1 | Local build used for the manual Syft proof of concept |
| `my-flask-app:v1` / `ghcr.io/precioushbb/my-flask-app:v1` | Section 3.2, Figures 2–7 | Local build tagged and pushed to GHCR as the versioned release |
| `temp-target` | `sbom.json`, `temp-target_latest_cyclonedx.json` | The image built inside the CI runner, the one the committed SBOM describes |

All three are builds of the same `Dockerfile`. Because each is a separate build, their digests differ.
Section 5.5 discusses this as a traceability gap.

**Syft 1.57.2** was used for the manual run in the Codespace. The SBOM metadata records **Syft v1.42.3**
because the CI step uses the Anchore Syft action, which runs its own bundled Syft version rather than the
one installed in the Codespace.

## 5. SSDF Mapping

Each practice below follows the same structure: the **evidence** from this repository, the **argument**
linking it to the practice, and a **conclusion** that states how far the evidence actually goes.

### 5.1 PS.1 — Protect All Forms of Code from Unauthorized Access and Tampering

**Evidence.** The trigger and runner in `.github/workflows/generate-sbom.yml`:

```yaml
on:
  push:
    branches: [main]

jobs:
  sbom:
    runs-on: ubuntu-latest
```

Every run in the Actions history (Figure 11) was triggered by a `git push` (Figure 10). None was started by
hand on a local machine.

**Argument.** Together, `on: push` and `runs-on: ubuntu-latest` give a clean-room build. GitHub provisions
a fresh runner for each run and destroys it afterwards, and the build starts only when a version-controlled
commit lands on `main`. A developer's laptop is different: it could have an inconsistent toolchain, it
could already be compromised, and its owner could change the code or the image between writing it and
scanning it.

This is a real improvement, but not an absolute guarantee. An ephemeral runner does not stop:

- a malicious commit reaching `main`;
- a compromised third-party Action;
- a compromised dependency;
- a mutable base-image tag (`python:3.9-slim`) resolving to a different image on a later build;
- overly broad workflow permissions.

**Conclusion.** The pipeline removes the specific opportunity for a person to tamper with the build output
on their own machine, which is an evidenced contribution to PS.1. A complete PS.1 implementation would add
branch protection, Actions pinned to commit SHAs, a base image pinned by digest, and dependency review.

### 5.2 PW.4 (SSDF task PS.3.2) — Maintain Provenance Data for All Components

**Evidence.** `sbom.json` / `temp-target_latest_cyclonedx.json`, generated by the workflow in
`.github/workflows/generate-sbom.yml`. The Flask entry is shown in section 4.

**Argument.** The SBOM is a complete ingredient list for the container. It records not only the libraries
named in `requirements.txt` but every nested dependency and OS package that came with the `python:3.9-slim`
base image. None of these are visible from the application's source code. When a Log4j-style
vulnerability is disclosed, the question "are we affected?" becomes a query against this file instead of
weeks of manual investigation.

The module labs label this practice PW.4. In SP 800-218 v1.1, PW.4 is titled "Reuse Existing,
Well-Secured Software", and the task that explicitly calls for an SBOM is **PS.3.2**: collect, safeguard,
maintain and share provenance data for all components of each release. The evidence here supports both.
Under PW.4, it shows exactly which third-party components the image reuses. Under PS.3.2, it is the
provenance record itself.

**Conclusion.** The SBOM captures the exact version and licence of every component automatically, during
the build. That satisfies the provenance requirement (PW.4 as labelled in the lab, PS.3.2 in the SSDF). The
SBOM also exposed a finding of its own: the image runs **Python 3.9, which reached end of life in October
2025** and no longer receives security fixes. That is precisely the kind of inherited risk provenance data
exists to surface.

### 5.3 RV.1 — Identify and Confirm Vulnerabilities on an Ongoing Basis

**Evidence.**

- The SBOM uses Syft's `cyclonedx-json` output format (section 3.1), the same format automated in
  `generate-sbom.yml`.
- The pipeline's **Trivy Vulnerability Scan** job has a "break build on CRITICAL" step. In run #6 it failed
  with exit code 1 on **OpenSSL CVE-2026-31789**: installed version `3.5.1-1+deb13u1`, fixed in
  `3.5.5-1~deb13u2` (Figure 12). The same run's "Build, Scan and Sign" job still generated, signed and
  saved the SBOM for auditors (Figure 13).
- Run #7, "Patch openssl vulnerability in base image", passed both jobs, including the CRITICAL gate
  (Figure 14).

**Argument.** Two tools do two different jobs here:

- **Syft** lists *what* is in the image. It does not check anything against a vulnerability database.
- **Trivy** checks those components against known-vulnerability databases and decides whether the build
  may continue.

The SBOM was produced as machine-readable CycloneDX JSON rather than a PDF for a reason. A PDF sits on a
desk. A JSON SBOM can be fed straight into Trivy, Grype or a SIEM and re-checked automatically whenever a
new CVE is published. Runs #6–#7 show the whole loop actually working:

1. **Identify:** Trivy found a critical CVE in a component inherited from the base image.
2. **Confirm:** the gate failed the build instead of just logging the finding.
3. **Remediate:** the base image was patched and the next run passed.

**Conclusion.** Machine-readable SBOM output, combined with a build-breaking Trivy gate, gives evidenced
vulnerability identification and confirmation on every push. That covers RV.1 and, through the remediation
in run #7, the start of RV.2 (assess, prioritise and remediate). The gap is in "ongoing". The pipeline only
runs when someone pushes, so a CVE published while the repository is idle would not be caught. Adding a
`schedule:` (cron) trigger that re-scans the archived SBOM daily would close that gap.

### 5.4 PS.2 — Provide a Mechanism for Verifying Software Release Integrity

**Evidence.** The pipeline signs the SBOM with Cosign, using GitHub's OIDC identity (keyless Sigstore
signing). This produces `sbom_json.bundle`. The certificate embedded in the bundle names the exact
workflow, branch and run:

```
Workflow:  https://github.com/precioushbb/7021SCN/.github/workflows/generate-sbom.yml@refs/heads/main
Run:       https://github.com/precioushbb/7021SCN/actions/runs/48384221839/attempts/1
Issuer:    https://token.actions.githubusercontent.com (GitHub Actions OIDC)
Runner:    github-hosted
```

**Argument.** An auditor does not have to trust the claim "this SBOM came from this pipeline". They can
verify it with the `cosign verify-blob` command in section 8. That needs stating precisely, though. The
signature proves the authenticity and integrity of the *SBOM file*. It does not prove that the build was
secure, that the image is free of malicious components, or that the SBOM describes one specific image.
That last point would need an attestation whose subject is the image digest
(`cosign attest --type cyclonedx`), which this submission does not yet produce.

**Conclusion.** The signed SBOM gives a real, verifiable integrity mechanism for the SBOM itself,
supporting PS.2. Binding it cryptographically to the released image is the next step.

### 5.5 PS.3 — Archive and Protect Each Software Release

**Evidence.** The image is stored in GHCR as a versioned package, `ghcr.io/precioushbb/my-flask-app:v1`
(Figure 7). The SBOM and its signature bundle are kept in this repository instead of being discarded with
the CI log.

**Argument.** PS.3 asks for more than producing a release once. The release and its records must be kept,
protected and retrievable later. Keeping the image under a stable tag, with its component inventory and
signature stored alongside it, is what makes a later audit of "what was in this release?" possible.

**Conclusion.** Together, the image, SBOM and bundle meet the intent of PS.3 (PS.3.1). The weakness is
traceability: as section 4.1 explains, the archived image (`my-flask-app:v1`) and the image the SBOM
describes (`temp-target`) are separate builds with different digests. The fix is for the CI workflow to
push the exact image it scanned, and to record that digest in the SBOM and the signature.

### 5.6 Summary

| SSDF practice | What this project's evidence shows | Evidence | Gap |
|---|---|---|---|
| **PS.1** Protect software | Builds only on an ephemeral GitHub-hosted runner, triggered by a commit | `generate-sbom.yml` (`on: push`, `runs-on: ubuntu-latest`), Figures 10–11 | No Action/base-image pinning or branch protection evidenced |
| **PW.4 / PS.3.2** Provenance | Exact name, version and licence of every component, captured automatically | `sbom.json`, section 4 | — |
| **RV.1** Identify vulnerabilities | Machine-readable SBOM plus a Trivy gate that caught, blocked and confirmed the fix of a critical CVE | `cyclonedx-json` output, Figures 12–14 | Push-triggered only; no scheduled re-scan |
| **PS.2** Verify integrity | Keyless Cosign signature bound to a named workflow run | `sbom_json.bundle` | Signs the SBOM file, not the image digest |
| **PS.3** Archive releases | Versioned image in GHCR; SBOM and bundle retained | Figure 7, `sbom.json`, `sbom_json.bundle` | Archived image and SBOM come from different builds |

## 6. Discussion / Limitations

- **A local scan proves the tool works, not compliance.** Anyone can change a locally built image before
  scanning it. The automated, signed pipeline (sections 3.3 and 5.1) is what closes that gap.
- **An SBOM is a point-in-time snapshot.** It is only accurate for the build that produced it, which is
  why it is regenerated on every push. Vulnerability data changes even when the code doesn't, which is
  why a scheduled re-scan is still needed (section 5.3).
- **Coverage depends on the scanner.** Syft catalogues OS packages, Python packages and executables from
  the image's file system. It cannot see runtime problems such as a misconfigured environment variable,
  or the application-logic flaws exploited in Task D. The SBOM complements dynamic testing; it does not
  replace it.
- **Volume cuts both ways.** 2,865 components (115 of them libraries) is far too many for a person to
  review. The SBOM is only useful when a scanner such as Trivy consumes it, which is the core of the RV.1
  argument.
- **Inherited risk dominates.** The one critical vulnerability found (OpenSSL), and the end-of-life
  Python 3.9 runtime, both came from the base image, not from the application code. The sustainable fix
  is a supported, minimal base image pinned by digest and updated by an automated dependency tool, not
  one-off patching.

## 7. Evidence Index

| Figure | File | What it shows |
|---|---|---|
| 1 | `evidence/01-manual-sbom-syft.png` | Manual `syft docker:... -o cyclonedx-json` run: 130 packages, 758 executables catalogued |
| 2 | `evidence/02-container-build.png` | `docker build -t my-flask-app:v1 .` completing all 13 build steps |
| 3 | `evidence/03-container-run-conflict-error.png` | A container-name conflict on `docker run`, resolved with `docker rm` before the container started |
| 4 | `evidence/04-container-live-app.png` | The built container serving the live Flask application |
| 5 | `evidence/05-registry-login.png` | `docker login ghcr.io` succeeding |
| 6 | `evidence/06-registry-push.png` | `docker tag` + `docker push` of the image to GHCR |
| 7 | `evidence/07-registry-package.png` | The pushed `my-flask-app` package listed in the GitHub Packages registry |
| 8 | `evidence/08-syft-install.png` | Syft 1.57.2 installed in the Codespace |
| 9 | `evidence/09-syft-version.png` | `syft version` confirming the installed version |
| 10 | `evidence/10-workflow-commit-push.png` | Committing and pushing `generate-sbom.yml` to automate SBOM generation |
| 11 | `evidence/11-workflow-runs-history.png` | Actions run history for "Task E - Supply Chain Audit (SBOM)", ending in a green run |
| 12 | `evidence/12-trivy-critical-gate-fail.png` | Run #6, "Trivy Vulnerability Scan": the "break build on CRITICAL" step fails (exit code 1) on OpenSSL CVE-2026-31789 |
| 13 | `evidence/13-build-scan-sign-success.png` | Run #6, "Build, Scan and Sign": SBOM generated with Anchore Syft, signed with Cosign and saved, while the run as a whole fails on the Trivy gate |
| 14 | `evidence/14-trivy-critical-gate-pass.png` | Run #7, "Patch openssl vulnerability in base image": both jobs pass, including the CRITICAL gate |
| 15 | `evidence/15-sbom-flask-entry.png` | `sbom.json` entry for flask 3.0.3: type `library`, licence BSD-3-Clause, CPE and purl `pkg:pypi/flask@3.0.3` |
| 16 | `evidence/16-generate-sbom.png` | `generate-sbom.yml`: `on: push` to `main`, `runs-on: ubuntu-latest`, Syft via `anchore/sbom-action` with `format: "cyclonedx-json"`, and Cosign `sign-blob` signing |

## References

- [NIST SP 800-218: Secure Software Development Framework (SSDF) Version 1.1](https://doi.org/10.6028/NIST.SP.800-218)
- [CycloneDX Specification Overview](https://cyclonedx.org/specification/overview/)
- [Anchore Syft](https://github.com/anchore/syft)
- [Aqua Security Trivy](https://github.com/aquasecurity/trivy)
- [Sigstore Cosign](https://github.com/sigstore/cosign)