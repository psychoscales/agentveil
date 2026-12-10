// Links local ../agentveil-core into node_modules/@psychoscales/agentveil for development.
// With `--install`, temporarily overrides @psychoscales/agentveil to install third-party deps before publishing core.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

const root = process.cwd()
const coreDir = process.env.AGENTVEIL_CORE_DIR
  ? resolve(process.env.AGENTVEIL_CORE_DIR)
  : resolve(root, '../agentveil-core')

const requiredArtifacts = [
  join(coreDir, 'dist', 'index.js'),
  join(coreDir, 'wasm', 'agentveil_core_bg.wasm'),
]
for (const file of requiredArtifacts) {
  if (!existsSync(file)) {
    console.error(`link-core: missing built core artifact at ${file}\nRun \`npm run build\` inside ${coreDir} first.`)
    process.exit(1)
  }
}

const withInstall = process.argv.includes('--install')
if (withInstall) {
  const pkgPath = join(root, 'package.json')
  const origText = readFileSync(pkgPath, 'utf8')
  const parsed = JSON.parse(origText)
  parsed.overrides = { ...(parsed.overrides ?? {}), '@psychoscales/agentveil': `file:${coreDir}` }
  try {
    writeFileSync(pkgPath, JSON.stringify(parsed, null, 2) + '\n')
    execFileSync('npm', ['install', '--no-package-lock'], { cwd: root, stdio: 'inherit' })
  } finally {
    writeFileSync(pkgPath, origText)
  }
}

const targetLink = join(root, 'node_modules', '@psychoscales', 'agentveil')
mkdirSync(dirname(targetLink), { recursive: true })
rmSync(targetLink, { recursive: true, force: true })
symlinkSync(coreDir, targetLink, 'dir')
console.log(`linked ${targetLink} -> ${coreDir}`)
