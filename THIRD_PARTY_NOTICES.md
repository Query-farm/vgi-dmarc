# Third-party notices

Worker code and the official Query.Farm TypeScript starter use the 0BSD license
in LICENSE. Added dependencies retain their own licenses:

- `saxes`: [license notice](licenses/saxes.txt).
- `xmlchars`: [license notice](licenses/xmlchars.txt).
- `yauzl`: [license notice](licenses/yauzl.txt).
- `pend`: [license notice](licenses/pend.txt).

`saxes` 6.0.0 is an archived upstream project. It is used behind explicit XML
size/depth/node/text limits, with DTDs disabled and malformed-input tests. The 2026-12-04
production dependency audit reported no known vulnerabilities. Upstream is archived;
parser maintenance remains a project responsibility. The exact runtime
and transitive versions are recorded in bun.lock. Authored fixtures contain no
customer traffic or private reports.

[Complete locked dependency notices](THIRD_PARTY_LICENSES.txt) are included in release archives and container images.
