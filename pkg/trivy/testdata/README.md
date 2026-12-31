# Trivy test fixtures

## harbor-hello-1.0.0-r0.apk

Signed APK test package copied unchanged from Project Harbor:

- Source path: `src/server/registry/apk/testdata/harbor-hello-1.0.0-r0.apk`
- Harbor source commit: `c5755639c2` (`feat(apk): Host And Proxy Alpine Package Repositories`)
- SHA-256: `e60178bdbda669409a3cf8f5b7631864296f7c03224b897539a067f60497643a`
- Package metadata: `harbor-hello`, version `1.0.0-r0`, architecture `noarch`
- Package license: MIT (declared in the package's `.PKGINFO`)
- Archive shape: gzip member 1 carries the RSA signature, member 2 carries
  `.PKGINFO`, member 3 carries `usr/share/harbor-hello/hello.txt`

The package is the Harbor test fixture built with abuild 3.18.0. It is used only
to exercise the real `apkInstalledRecord` parser and to run the real Trivy APK
SBOM test. No Alpine release metadata (such as `/etc/os-release`) is synthesized
from it.
