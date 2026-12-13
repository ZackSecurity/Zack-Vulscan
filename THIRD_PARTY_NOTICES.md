# Third-Party Notices

Zack-Vulscan is licensed under GPL-3.0-or-later. Third-party components remain
under their own licenses. The full license texts are included in
[THIRD_PARTY_LICENSES/](THIRD_PARTY_LICENSES/).

All third-party licenses listed here are permissive licenses compatible with
GPLv3. The GPL-3.0-or-later license applies to the original Zack-Vulscan code,
not to the third-party components.

## Bundled executables and templates

| Component | Version | License | Notice |
|-----------|---------|---------|--------|
| ProjectDiscovery nuclei | 3.11.1 | MIT | `THIRD_PARTY_LICENSES/projectdiscovery-nuclei-MIT.txt` |
| ProjectDiscovery nuclei-templates | pruned snapshot | MIT | `THIRD_PARTY_LICENSES/projectdiscovery-nuclei-templates-MIT.txt` |

The nuclei binary and template files are distributed as separate third-party
works. Their upstream repositories contain additional notices for their own
dependencies.

## Go standard library

The scanner binaries are statically linked with the Go standard library.

- License: BSD-3-Clause
- Text: `THIRD_PARTY_LICENSES/go-standard-library-BSD-3-Clause.txt`

## Runtime Go modules

| Module | Version | License | Text |
|--------|---------|---------|------|
| github.com/xuri/excelize/v2 | v2.9.0 | BSD-3-Clause | `excelize-BSD-3-Clause.txt` |
| github.com/xuri/efp | v0.0.0-20240408161823-9ad904a10d6d | BSD-3-Clause | `xuri-efp-BSD-3-Clause.txt` |
| github.com/xuri/nfp | v0.0.0-20240318013403-ab9948c2c4a7 | BSD-3-Clause | `xuri-nfp-BSD-3-Clause.txt` |
| github.com/mohae/deepcopy | v0.0.0-20170929034955-c48cc78d4826 | MIT | `mohae-deepcopy-MIT.txt` |
| github.com/richardlehane/mscfb | v1.0.4 | Apache-2.0 | `richardlehane-mscfb-Apache-2.0.txt` |
| github.com/richardlehane/msoleps | v1.0.4 | Apache-2.0 | `richardlehane-msoleps-Apache-2.0.txt` |
| golang.org/x/crypto | v0.50.0 | BSD-3-Clause | `golang-x-crypto-BSD-3-Clause.txt` |
| golang.org/x/net | v0.53.0 | BSD-3-Clause | `golang-x-net-BSD-3-Clause.txt` |
| golang.org/x/text | v0.36.0 | BSD-3-Clause | `golang-x-text-BSD-3-Clause.txt` |
| gopkg.in/yaml.v3 | v3.0.1 | MIT / Apache-2.0 | `yaml-v3-LICENSE.txt`, `yaml-v3-NOTICE.txt` |

`go.mod` may also list build/test-only modules that are not linked into the
distributed scanner binaries. Those modules retain their upstream licenses.

## Local lab Maven dependencies

The optional `lab-java/` vulnerability lab pulls third-party Java artifacts at
build time (including Spring Boot, Struts, Log4j, Shiro, Fastjson, Tomcat,
Commons, and their dependencies). Those artifacts are not part of the scanner
binary. They remain under their upstream licenses, primarily Apache-2.0,
MIT, and BSD-3-Clause. Their license files are available from Maven Central and
each project's source repository.

## Project data

`config/finger.yaml`, `config/blackfinger.txt`,
`config/generic-pocs.txt`, and `config/generic-ssl-pocs.txt` are distributed
as part of Zack-Vulscan under GPL-3.0-or-later. See the root [LICENSE](LICENSE).
