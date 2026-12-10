// Release bundling for open-source harness adapters: one minified ESM file per package,
// no source maps, and clean .d.ts declarations referencing `@psychoscales/agentveil`.
import { build } from 'esbuild'
import { readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const packages = {
  pi: { external: ['@earendil-works/*', '@psychoscales/agentveil'] },
  dsh: { external: ['@deepseek-ai/*', '@psychoscales/agentveil'] },
}

function walkDist(dir, pkgName) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) {
      walkDist(path, pkgName)
      continue
    }
    if (name.endsWith('.map') || (name.endsWith('.js') && path !== join('packages', pkgName, 'dist', 'index.js'))) {
      rmSync(path)
      continue
    }
    if (name.endsWith('.d.ts')) {
      const orig = readFileSync(path, 'utf8')
      const next = orig.replace(/(['"])(\.\.?\/[^'"]+?)(?<!\.d)\.ts\1/g, '$1$2.js$1')
      if (next !== orig) writeFileSync(path, next)
    }
  }
}

for (const [name, { external }] of Object.entries(packages)) {
  const root = join('packages', name)
  await build({
    entryPoints: [join(root, 'src', 'index.ts')],
    outfile: join(root, 'dist', 'index.js'),
    bundle: true,
    minify: true,
    format: 'esm',
    platform: 'node',
    target: 'node22',
    external,
    legalComments: 'none',
    sourcemap: false,
    logLevel: 'warning',
  })
  walkDist(join(root, 'dist'), name)
  console.log(`bundled ${root}/dist/index.js`)
}
