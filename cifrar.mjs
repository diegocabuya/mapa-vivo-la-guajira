// Cifra fuente/ en c/ (AES-GCM, clave derivada con PBKDF2). Uso: CLAVE='…' node cifrar.mjs
import {existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {dirname} from 'node:path';
import assert from 'node:assert';
const {subtle} = crypto, bytes = t => new TextEncoder().encode(t), clave = process.env.CLAVE;
assert(clave?.length >= 12, 'Ponga en CLAVE una clave de 12 caracteres o más');
const sal = existsSync('c/sal.bin') ? readFileSync('c/sal.bin') : crypto.getRandomValues(new Uint8Array(16));
const llave = async k => subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt: sal, iterations: 600000}, await subtle.importKey('raw', bytes(k), 'PBKDF2', false, ['deriveKey']), {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
const L = await llave(clave), lista = d => readdirSync('fuente/' + d).filter(f => !f.startsWith('.')).map(f => d + '/' + f);
const rutas = ['index.html', 'capas.json', 'guc.json', 'estilo.json', 'preparar_datos.py', 'glosario.py', ...lista('datos'), ...lista('fotos')];
rmSync('c', {recursive: true, force: true}); mkdirSync('c'); writeFileSync('c/sal.bin', sal);
for (const u of rutas) {
  const iv = crypto.getRandomValues(new Uint8Array(12)), b = await subtle.encrypt({name: 'AES-GCM', iv, additionalData: bytes(u)}, L, readFileSync('fuente/' + u));
  mkdirSync(dirname('c/' + u), {recursive: true}); writeFileSync(`c/${u}.bin`, Buffer.concat([iv, Buffer.from(b)]));
}
// comprobación: todo abre con la clave, nada abre con otra
const abre = (k, u) => { const b = readFileSync(`c/${u}.bin`); return subtle.decrypt({name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: bytes(u)}, k, b.subarray(12)); };
for (const u of rutas) assert(Buffer.from(await abre(L, u)).equals(readFileSync('fuente/' + u)), u);
await assert.rejects(abre(await llave(clave + 'x'), 'index.html'));
console.log(rutas.length, 'archivos cifrados y comprobados');
