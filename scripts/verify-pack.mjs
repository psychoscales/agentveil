// Verifies that each workspace adapter tarball includes required runtime files and excludes source/maps.
import { execFileSync } from 'node:child_process'

function inspectPack(workspace, required, forbidden) {
  const raw = execFileSync('npm', ['pack', '--dry-run', '--json', '-w', workspace], { encoding: 'utf8' })
  const parsed = JSON.parse(raw)
  const files = (Array.isArray(parsed) ? parsed[0]?.files : parsed?.files)?.map((f) => f.path) ?? []
  if (!files.length) {
    throw new Error(`${workspace}: npm pack returned no files`)
  }
  const errors = []
  for (const req of required) {
    if (!files.includes(req)) errors.push(`${workspace}: missing required tarball file ${req}`)
  }
  for (const file of files) {
    for (const re of forbidden) {
      if (re.test(file)) errors.push(`${workspace}: forbidden file in tarball: ${file}`)
    }
  }
  if (errors.length) {
    throw new Error(errors.join('\n'))
  }
  console.log(`verify:pack ${workspace} passed (${files.length} files): ${files.join(', ')}`)
}

inspectPack(
  'packages/dsh',
  ['dist/index.js', 'dist/index.d.ts', 'client/client.js', 'cordis.patch.yml', 'LICENSE', 'README.md', 'package.json'],
  [/^src\//, /^test\//, /\.map$/, /^wasm\//, /(?<!\.d)\.ts$/],
)

inspectPack(
  'packages/pi',
  ['dist/index.js', 'dist/index.d.ts', 'LICENSE', 'README.md', 'package.json'],
  [/^src\//, /^test\//, /\.map$/, /(?<!\.d)\.ts$/],
)
