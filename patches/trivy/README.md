# Trivy source patches

`task build:trivy` applies every `*.patch` file in this folder to the Trivy tag pinned as
`TRIVY_BASE_IMAGE_VERSION` in [`versions.env`](../../versions.env), before it compiles the Trivy
CLI. The build fails if a patch does not apply.

| Patch | What it does |
|-------|--------------|
| `hardlinks.patch` | Reads files that are hard links in an image layer, such as the os-release file and the rpm database of ostree-based images. |

The files are changes to [Trivy](https://github.com/aquasecurity/trivy) and carry its license,
Apache-2.0. The header of each patch names the tag it was made for and the upstream commit it was
written on. `hardlinks.patch` includes its unit tests. It raises the version in Trivy's cache keys,
so the cache keys expected by Trivy's own `pkg/fanal/artifact/image/image_test.go` no longer match
in a patched tree.

## Version

A patched Trivy reports the file names of its patches as build metadata, for example
`0.77.0+patched.hardlinks`. Harbor shows `0.77.0 (4443afac+patched.hardlinks)` as the scanner
version. File names may therefore contain only letters, digits and hyphens before `.patch`.

## When to drop a patch

Drop a patch when the pinned Trivy contains the change. To check, move the patch file out of this
folder, build with the new tag and run `task test:component`. For `hardlinks.patch`, the test
"find OS packages behind hard links" must pass without the patch. Then delete the patch file, its
row above and the matching section of the main README. The build needs no other edit.

A patch that no longer applies proves nothing by itself: the code around it may have changed, or
upstream may have solved the problem in another way. Run the check above first.

If the new tag does not contain the change, keep the patch: apply it to a clone of the new tag,
resolve the conflicts, and replace the file with the output of `git diff`. Keep the header.
