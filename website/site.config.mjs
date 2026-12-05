// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
export default {
  owner: 'dyokto',
  name: 'mustbreak',
  license: 'Apache-2.0',
  description:
    'Negative tests for OAuth, MCP authorization, ID-JAG and AuthZEN implementations: each case sends what the spec forbids and checks the refusal.',
  tagline: ['Send what the spec forbids.', 'Check that it is refused.'],
  pitch:
    'Conformance suites check that an implementation does what the spec describes. mustbreak checks what happens when someone sends what the spec forbids: a Client ID Metadata Document URL on a private address, an ID-JAG addressed to another authorization server, a token minted for a different resource. Each case cites the section and level it tests and reports pass, fail, skip or error.',
  facts: ['Go', 'one static binary', 'GitHub Action', 'Apache-2.0'],
  status: {
    label: 'v0.1.2.',
    text: 'Only the latest release receives fixes. Run it against your own deployment or a local build, not services you do not own.',
  },
  failClosed:
    'No evidence is never a pass. If the target never answered, never fetched, or the honest control attempt failed, the case reports error, not pass.',
  primaryDoc: { slug: 'overview', label: 'Cases' },
  verify:
    'Each release has a cosign-signed checksums.txt, an SPDX SBOM per archive and SLSA build provenance.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview' },
    { src: 'docs/interop.md', slug: 'interop', title: 'Interop results' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', group: 'Project' },
  ],
  quickstart: {
    setup: 'go build -o bin/ .',
    path: ['bin'],
    replace: [[/(mustbreak (?:version )?)(?:v?\d+\.\d+\.\d+[\w.-]*|dev)\b/g, '$1VERSION']],
  },
};
