/// Makes sure the test captures exist before any browser starts.
///
/// The captures are synthesised rather than recorded — so that no real address or
/// credential from anybody's network is in the repository — which means a fresh clone has
/// none of them. The engine knows how to write them, so it is asked to, once, before the
/// workers begin.

import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { binary, fixtures, startEngine } from './engine'

/// The captures the specs in this folder ask for by name.
const needed = ['basic-lan.pcap', 'mixed-devices.pcap']

export default async function globalSetup(): Promise<void> {
  if (!needed.every((f) => existsSync(join(fixtures, f)))) {
    execFileSync(binary(), ['gen-fixtures', fixtures], { stdio: 'inherit' })
    const missing = needed.filter((f) => !existsSync(join(fixtures, f)))
    if (missing.length) {
      throw new Error(`the engine wrote the test captures but ${missing.join(', ')} is not among them`)
    }
  }

  // The interface is compiled into the binary, and only when it is asked for: a plain
  // `cargo test` or `cargo build` writes over the same path with a binary that has no
  // interface in it, and then serves a page saying so. Every test would fail waiting for
  // an application that was never sent. Finding that out here says it in one line instead
  // of thirty timeouts.
  const engine = await startEngine()
  try {
    const page = await fetch(`${engine.origin}/`).then((r) => r.text())
    if (!page.includes('id="root"')) {
      throw new Error(
        `${binary()} serves no interface, so there is nothing for a browser to test.\n` +
          'Something has rebuilt it without the feature that puts the interface inside it:\n\n' +
          '    cd ui && npm run build\n' +
          '    cargo build -p wiremap-engine --features embed-ui\n',
      )
    }
  } finally {
    engine.stop()
  }
}
