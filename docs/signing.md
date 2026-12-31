# Signing the Windows app

**Today the app is not signed.** Windows shows "Windows protected your PC", because it does not know who made it. This page
says how to check an unsigned app, and what to do to sign it. The signing steps have **not been run**: they need an account
that only the owner of the project can open.

## Check the app you downloaded

Every release has the zip, its SHA-256, `SHA256SUMS`, and a list of everything inside (`.cdx.json`, an SBOM).

```powershell
(Get-FileHash .\sarab-1.0.0-windows.zip -Algorithm SHA256).Hash
```

It must be the same as in the `.sha256` file. That finds a damaged or swapped download. It does not help if somebody took
over the GitHub account, because then both would be changed.

**Stronger: build it yourself and compare.** The same source, on Windows with the same version of Python 3.12, gives the
same zip, byte for byte:

```
git checkout v1.0.0
python -m pip install --require-hashes --only-binary :all: -r requirements-lock.txt -r tools/app/requirements-lock.txt
python -m pip install --no-deps --no-build-isolation .
python tools/build_app.py
```

Use a new virtual environment. GitHub builds the app twice on every change, and stops if the two are different. The exact
version of Python is in the `.cdx.json` file.

## Which way to sign

| Way | Cost | Who can use it | Good to know |
|---|---|---|---|
| [SignPath Foundation](https://signpath.org) | free for open source | projects it accepts | It wants a build on GitHub, two-factor login, a "Code signing policy" on the project's page, and a person who approves each release. The certificate is in the name of SignPath Foundation. Hacking tools are refused |
| [Azure Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/overview) (was Trusted Signing) | a paid subscription each month | organizations in the US, Canada, the EU, the UK and a few other countries; single persons only in the US and Canada | No key to look after |
| A certificate from a certificate company (OV) | paid each year | most countries, after a check of who you are | The key is on a USB token or in the company's cloud, so GitHub needs that company's own tool |

**The plan for Sarab: SignPath Foundation.** It is free, and its terms name no country. It chooses which projects it takes, so
it can say no. For a single person outside the US and Canada, Azure is not open.

**A signature does not end the warning at once.** Microsoft says so for every kind of certificate, also the expensive EV
ones. The name of the publisher is shown from the first day, and the warning goes away when enough people have used the
app. So sign every release, always with the same name.

## The steps

Do these once, by hand:

1. Turn on two-factor login on GitHub.
2. Apply at SignPath Foundation. Put the section "Code signing policy" with the text it asks for in the README.
3. In GitHub: Settings > Environments > New environment `signing`. Add yourself under **Required reviewers**, and allow only
   tags `v*`. So nobody, and no pull request, can sign without your click.
4. Put the secrets in that environment, not in the repository.

| Way | Secrets of the environment `signing` | Settings (variables) |
|---|---|---|
| SignPath | `SIGNPATH_API_TOKEN` | organization id, project, signing policy |
| Azure | `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`. No password: GitHub logs in with OIDC (`id-token: write`) | endpoint, account, certificate profile |
| A certificate on your own computer | none: sign there | - |

Then the release goes in this order. The order matters: a checksum made before signing would be wrong.

1. `python tools/build_app.py`: the unsigned app. Keep its SHA-256 for people who build it themselves.
2. Sign `dist/sarab/sarab.exe` and `dist/sarab/sarab-cli.exe`, with a time stamp. Without one, the signature ends together
   with the certificate.
3. `python tools/build_app.py --pack`: makes the zip and its SHA-256 again from the signed files, and builds nothing.
4. `python tools/sbom.py`: the list of contents and `SHA256SUMS`.
5. Check the signature, then upload.

### Azure: the job's steps

```yaml
permissions:
  contents: write
  id-token: write
environment: signing
steps:
  # after tools/build_app.py. Pin both actions to a commit, as all others here
  - uses: azure/login@v3
    with:
      client-id: ${{ secrets.AZURE_CLIENT_ID }}
      tenant-id: ${{ secrets.AZURE_TENANT_ID }}
      subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}
  - uses: azure/artifact-signing-action@v2
    with:
      endpoint: https://weu.codesigning.azure.net
      signing-account-name: ${{ vars.SIGNING_ACCOUNT }}
      certificate-profile-name: ${{ vars.SIGNING_PROFILE }}
      files-folder: ${{ github.workspace }}\dist\sarab
      files-folder-filter: exe
      file-digest: SHA256
      timestamp-rfc3161: http://timestamp.acs.microsoft.com
      timestamp-digest: SHA256
  - run: python tools/build_app.py --pack
```

The identity needs the role "Artifact Signing Certificate Profile Signer", and nothing more.

### SignPath: the job's steps

Upload the folder `dist/sarab` with `actions/upload-artifact`, send its id with
[signpath/github-action-submit-signing-request](https://github.com/SignPath/github-action-submit-signing-request), wait for
your approval, and put the signed files back in `dist/sarab` before `--pack`. SignPath gives the exact values when it
accepts a project, so they are not written here.

### On your own computer

```powershell
signtool sign /a /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 dist\sarab\sarab.exe dist\sarab\sarab-cli.exe
```

### Check, whichever way

```powershell
signtool verify /pa /all dist\sarab\sarab.exe dist\sarab\sarab-cli.exe
```

`/pa` is needed: without it, signtool checks the rules for drivers. The answer must say that both files were verified.

## If something goes wrong

- **The signature fails:** do not upload. An unsigned app with a right SHA-256 is better than a half-signed one.
- **A key or token may be known to others:** revoke it at the signing service first, then delete the secret, then say so on
  the release page.
- **A bad release was signed:** delete its files, publish a new version, and ask the service to revoke the signature.
