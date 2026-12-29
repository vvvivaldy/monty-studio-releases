// Monty Studio archive verifier. Requires Node.js 20 or newer. No network access.
import {createHash,verify} from 'node:crypto'
import {readFileSync,createReadStream,statSync} from 'node:fs'
import {resolve,dirname,join,basename} from 'node:path'
import {fileURLToPath} from 'node:url'
import assert from 'node:assert/strict'
const [manifest,archive]=process.argv.slice(2)
if(!manifest)throw Error('node verify.mjs <darwin-arm64.json | win32-x64.json> [archive.zip]')
const key=readFileSync(join(dirname(fileURLToPath(import.meta.url)),'update.pub'))
assert.equal(createHash('sha256').update(key).digest('hex'),'0b538eaf1a850b92b26cfd8b1996d46996875ab4228684e1e5c613b9733f80a1','Check the public key fingerprint.')
const m=JSON.parse(readFileSync(manifest,'utf8'))
assert.equal(m.product,'com.vvvivaldy.kinodesk')
assert.match(m.version,/^(?:0|[1-9][0-9]{0,6})(?:\.(?:0|[1-9][0-9]{0,6})){2}$/)
assert(['darwin-arm64','win32-x64'].includes(m.platform))
assert.equal(m.file,'Monty-Studio-'+m.version+'-'+m.platform+'.zip')
assert.equal(basename(manifest),m.platform+'.json')
assert(Number.isSafeInteger(m.bytes)&&m.bytes>0&&m.bytes<=2147483648)
assert.match(m.sha256,/^[a-f0-9]{64}$/)
assert(typeof m.notes==='string'&&m.notes.length<=2000)
const signed=Buffer.from(JSON.stringify([m.product,m.version,m.platform,m.file,m.bytes,m.sha256,m.notes]),'utf8')
assert(verify(null,signed,key,Buffer.from(m.signature,'base64')),'Invalid Ed25519 signature')
const path=archive?resolve(archive):join(dirname(resolve(manifest)),m.file)
assert.equal(statSync(path).size,m.bytes,'Wrong archive size')
const actual=createHash('sha256')
for await (const chunk of createReadStream(path))actual.update(chunk)
assert.equal(actual.digest('hex'),m.sha256,'Wrong SHA-256')
console.log('Verified Ed25519 and SHA-256',m.version,m.platform,m.file,m.sha256)
