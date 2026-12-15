# Task E: Compliance and Supply Chain

**Artifact:** Software Bill of Materials (SBOM), CycloneDX 1.6 format
**Target:** `my-flask-app:v1`, the containerised Task C/D Flask application
**Tools used:** Syft (SBOM generation), Docker, GitHub Container Registry (GHCR), GitHub Actions and Codespace, Cosign/Sigstore (artifact signing)

## 1. Files

| File | Purpose |
|---|---|
| `Dockerfile` | Defines the container image that is scanned to produce the SBOM |
| `.github/workflows/generate-sbom.yml` | CI pipeline that builds the image and generates the SBOM automatically on every push |
| `sbom.json` (and `temp-target_latest_cyclonedx.json`) | The generated CycloneDX SBOM — 2,865 components catalogued from the built image |
| `sbom_json.bundle` | Sigstore/cosign signature bundle binding the SBOM to the exact workflow run that produced it |
| `evidence/` | Evidence from the manual and automated SBOM generation (see section 6) |

## 2. Why SBOM Matters

The NIST Secure Software Development Framework (SSDF, SP 800-218)
requires organisations to protect the build process, record provenance for every component, and be able to
identify vulnerabilities on an ongoing basis. An SBOM, produced as part of an automated pipeline rather
than written by hand, is the artifact that satisfies all three requirements at once. section 3 – section 5 map this
project's own evidence to the specific SSDF practices concerned; the full write-up of each mapping is in
`ssdf-mapping.md`.

## 3. Generating the SBOM

### 3.1 Manual generation (proof of concept)

Syft was run directly against the locally built image to confirm the tool and output format before
automating it:

```bash
syft docker:task-e-target:latest -o cyclonedx-json=local-sbom.json
```

```
✓ Loaded image          task-e-target:latest
✓ Parsed image           sha256:759b1dfb4f73151f164079bf2d3c77b85e1f8e188d4df8bcda7155a1ad82954744dd9dfe1328fbc39bcb63b69a9694cf5127a1b1fddfeddb5131a0794d5c503b
✓ Cataloged contents
   ├── Packages                [130 packages]
   ├── File metadata           [2,728 locations]
   ├── File digests            [2,728 files]
   └── Executables             [758 executables]
```

### 3.2 Building and pushing the target image

The image under test was built from the project's `Dockerfile` (Task D's `python:3.9-slim` base, non-root
`secureuser`, installed from `requirements.txt`):

```bash
docker build -t my-flask-app:v1 .
```

The build completed in 13/13 steps, and the container was confirmed running and serving the application at
`http://<codespace-host>-8080` before the image was authenticated and pushed to GitHub Container Registry
(GHCR) for use as a stable, versioned scan target:

```bash
docker login ghcr.io -u precioushbb
docker tag my-flask-app:v1 ghcr.io/precioushbb/my-flask-app:v1
docker push ghcr.io/precioushbb/my-flask-app:v1
```

The pushed package (`my-flask-app`, private) is visible in the GitHub Packages registry.

### 3.3 Automating generation in CI

Syft 1.57.2 was installed and automated inside a GitHub Actions workflow, `generate-sbom.yml`, so that a
fresh SBOM is produced on every push rather than relying on a developer to remember to run it:

```bash
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin
syft version   # 1.57.2
```

```bash
git add .github/workflows/generate-sbom.yml
git commit -m "Automate SBOM generation for Task E"
git push
```

The workflow's run history in GitHub Actions ("Task E - Supply Chain Audit (SBOM)") shows the pipeline's
iteration: early failed runs while the Dockerfile path and workflow syntax were fixed, followed by a
successful **"Audit run statement"** run, the addition of a **Trivy scan and Cosign signing step**, a
**patch for an OpenSSL CVE in the base image**, and the final green **"task-e evidence json"** run
(`#8`, commit `f166d55`) used as the evidence for this report.

## 4. What the SBOM Contains

The generated `sbom.json` is a valid CycloneDX 1.6 document describing the image `temp-target`
(digest `sha256:3e824f...`), produced by `syft` v1.42.3, and cataloguing **2,865 components**. Each entry
records the package's exact name, version, license and the file path it was found at inside the image, for
example:

```json
{
  "type": "library",
  "name": "flask",
  "version": "3.0.3",
  "licenses": [{ "license": { "id": "BSD-3-Clause" } }],
  "purl": "pkg:pypi/flask@3.0.3"
}
```

This single entry is enough to show, instantly and without opening a single line of source code, that the
image ships Flask 3.0.3 under a BSD-3-Clause licence — exactly the kind of lookup a security team needs
when a new CVE is disclosed against a specific library version.

## 5. Tamper-Evidence: Signing the SBOM

The SBOM itself is only trustworthy if its origin can be verified. The pipeline signs the generated SBOM
with Cosign using GitHub's OIDC identity (keyless/Sigstore signing), producing `sbom_json.bundle`. The
embedded certificate's Subject Alternative Name cryptographically proves the SBOM was produced by:

```
Workflow:  https://github.com/precioushbb/7021SCN/.github/workflows/generate-sbom.yml@refs/heads/main
Run:       https://github.com/precioushbb/7021SCN/actions/runs/48384221839/attempts/1
Issuer:    https://token.actions.githubusercontent.com (GitHub Actions OIDC)
Runner:    github-hosted
```

This means anyone auditing the artifact later does not have to take the claim "this SBOM matches this
build" on trust — it is cryptographically verifiable, which is what turns an SBOM from a document into
compliance-grade evidence (see the PS.1 discussion in `ssdf-mapping.md`).

## 6. Discussion / Limitations

- **A local, manually run `syft` scan proves the tool works, but it does not prove compliance.** Anyone
  could edit a locally built image before scanning it. The automated, signed CI pipeline in section 3.3 and section 5 is
  what actually closes that gap, by moving the scan out of the developer's hands and onto an auditable,
  ephemeral runner.
- **An SBOM is a point-in-time snapshot.** It must be regenerated on every build, which is why the
  workflow is triggered on every push rather than run once and archived.
- **Coverage depends on the scanner.** Syft catalogued OS packages, Python packages and executables from
  the image's file system; it cannot see vulnerabilities introduced only at runtime (e.g. a misconfigured
  environment variable), so the SBOM complements, rather than replaces, the dynamic analysis in Task D.
- **Volume is a double-edged sword.** 2,865 components is realistic for a Python base image but also means
  the SBOM is only useful if it feeds an automated scanner (Trivy, Grype, a SIEM) rather than being read
  manually, this is the basis of the RV.1 argument in `ssdf-mapping.md`.

## 7. Evidence Index

| Figure | File | What it shows |
|---|---|---|
| 1 | `evidence/01-manual-sbom-syft.png` | Manual `syft docker:... -o cyclonedx-json` run: 130 packages, 758 executables catalogued |
| 2 | `evidence/02-container-build.png` | `docker build -t my-flask-app:v1 .` completing all 13 build steps |
| 3 | `evidence/03-container-run-conflict-error.png` | A container-name conflict on `docker run`, resolved with `docker rm` before the container started successfully |
| 4 | `evidence/04-container-live-app.png` | The built container serving the live Flask application |
| 5 | `evidence/05-registry-login.png` | `docker login ghcr.io` succeeding |
| 6 | `evidence/06-registry-push.png` | `docker tag` + `docker push` of the image to GHCR |
| 7 | `evidence/07-registry-package.png` | The pushed `my-flask-app` package listed in the GitHub Packages registry |
| 8 | `evidence/08-syft-install.png` | Syft 1.57.2 installed inside the CI/dev environment |
| 9 | `evidence/09-syft-version.png` | `syft version` confirming the installed version |
| 10 | `evidence/10-workflow-commit-push.png` | Committing and pushing `generate-sbom.yml` to automate SBOM generation |
| 11 | `evidence/11-workflow-runs-history.png` | GitHub Actions run history for "Task E - Supply Chain Audit (SBOM)", showing iteration to a final green run |
| 12 | `evidence/12-trivy-critical-gate-fail.png` | Run #6, job "Trivy Vulnerability Scan": the "break build on CRITICAL" step fails with exit code 1 on openssl CVE-2026-31789 (installed 3.5.1-1+deb13u1, fixed in 3.5.5-1~deb13u2) |
| 13 | `evidence/13-build-scan-sign-success.png` | Run #6, job "Build, Scan and Sign": succeeds, generating the SBOM with Anchore Syft, signing it with Cosign and saving the artifact for auditors, while the run as a whole fails on the Trivy gate |
| 14 | `evidence/14-trivy-critical-gate-pass.png` | Run #7, "Patch openssl vulnerability in base image": both jobs pass, including the Trivy "break build on CRITICAL" step, confirming the remediation |
| – | `sbom.json` / `temp-target_latest_cyclonedx.json` | The generated CycloneDX SBOM (2,865 components) |
| – | `sbom_json.bundle` | Cosign/Sigstore signature binding the SBOM to workflow run `48384221839` |
