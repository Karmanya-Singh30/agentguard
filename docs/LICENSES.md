# Dependency licences

AgentGuard is MIT (see `LICENSE`). This is an engineering check, not legal advice.

| Dependency | Role | Licence | Source opened (2026-12-07) |
|---|---|---|---|
| biscuit-python 0.4.0 (`biscuit_auth`) | runtime | Apache-2.0 | `LICENSE` file in https://github.com/biscuit-auth/biscuit-python (Apache License 2.0 text; its `pyproject.toml` points `license` at that file). The PyPI JSON for 0.4.0 has no licence field or classifier, so the GitHub file is the evidence. |
| cryptography 51.0.1 | runtime | Apache-2.0 OR BSD-3-Clause (dual) | PyPI JSON https://pypi.org/pypi/cryptography/json (`license_expression`), and `LICENSE` in https://github.com/pyca/cryptography ("either of the licenses found in LICENSE.APACHE or LICENSE.BSD") |
| pytest, hypothesis, ruff | dev only | not checked | not opened; dev tools are not redistributed with the package |

Compatibility: MIT-licensed code may depend on Apache-2.0 and BSD-3-Clause libraries. Both are permissive; Apache-2.0 requires
retaining its notice and licence text if a dependency is redistributed (for example, bundled in a Docker image or
binary). The repository itself does not vendor either library.

Files the demo site does vendor: GSAP and ScrollTrigger 3.15.1 (GSAP Standard "No Charge" licence, not MIT;
`site/assets/vendor/LICENSE-gsap.txt`), three.js 0.180.0 with its RoomEnvironment and RoundedBoxGeometry addons (MIT;
`site/assets/vendor/three/LICENSE`) and the IBM Plex fonts (SIL OFL 1.1; `site/assets/fonts/OFL.txt`). Transitive dependencies (for example the
cffi/pycparser chain pulled in by cryptography, and biscuit-python's Rust crates compiled into its wheel) were NOT audited.
