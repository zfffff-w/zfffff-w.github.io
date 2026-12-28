const fs = require('fs');
const zlib = require('zlib');
const crypto = require('crypto');

function grabVault(html) {
  const m = /\b(?:let|const)\s+VAULT\s*=\s*\{/.exec(html);
  if (!m) throw new Error('VAULT declaration not found');
  const objStart = html.indexOf('{', m.index);
  let d = 0, q = null, e = false, j = objStart;
  for (; j < html.length; j++) {
    const c = html[j];
    if (q) { if (e) e = false; else if (c === '\\') e = true; else if (c === q) q = null; continue; }
    if (c === '"') q = c; else if (c === '{') d++; else if (c === '}') { d--; if (d === 0) { j++; break; } }
  }
  return { s: m.index, e: j, obj: JSON.parse(html.slice(objStart, j)) };
}

const sha256 = b => crypto.createHash('sha256').update(b).digest('hex');

const files = fs.readdirSync('.sync_p2').filter(f => f.startsWith('part_')).sort();
if (files.length !== 8) throw new Error('Expected 8 parts, got ' + files.length);
const b64 = files.map(f => fs.readFileSync('.sync_p2/' + f, 'utf8').replace(/\s+/g, '')).join('');
if (b64.length !== 114488) throw new Error('b64 length mismatch: ' + b64.length);
if (sha256(Buffer.from(b64, 'utf8')) !== '1ba6da190dc6f750a3dc85935f5c99b8497260c0a561771bec66c682d41186d4') throw new Error('b64 sha256 mismatch');
const payloadStr = zlib.gunzipSync(Buffer.from(b64, 'base64')).toString('utf8');
const payload = JSON.parse(payloadStr);

const expJs = '8d04ea8e9652777b8e7782b1c46f903241de03d58de83da92757516b20c8e14c';
const expHtml = '334fd628825376576d3f04d93ae31097fa413b4337c429487b17bee9e2e510cb';
if (sha256(Buffer.from(payload.js, 'utf8')) !== expJs) throw new Error('Inner JS sha256 mismatch');
if (sha256(Buffer.from(payload.html, 'utf8')) !== expHtml) throw new Error('Inner HTML sha256 mismatch');

const oldOuter = fs.readFileSync('index.html', 'utf8');
const gv = grabVault(oldOuter);
const VAULT = gv.obj;
if (VAULT.salt !== 'Ce12ENNrQHHREzvSowln4g==' || VAULT.iter !== 310000) throw new Error('Unexpected salt/iter');

const key = crypto.pbkdf2Sync('307666', Buffer.from(VAULT.salt, 'base64'), VAULT.iter, 32, 'sha256');
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([cipher.update(Buffer.from(payloadStr, 'utf8')), cipher.final(), cipher.getAuthTag()]);
const newVault = { v: 1, iter: VAULT.iter, salt: VAULT.salt, iv: iv.toString('base64'), ct: ct.toString('base64') };

let outHtml = oldOuter.slice(0, gv.s) + 'let VAULT = ' + JSON.stringify(newVault) + ';' + oldOuter.slice(gv.e);
outHtml = outHtml.replace(/<meta name="build" content="[^"]*">/, '<meta name="build" content="orig-2026-12-28-r5">');

const ngv = grabVault(outHtml).obj;
const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ngv.iv, 'base64'));
decipher.setAuthTag(Buffer.from(ngv.ct, 'base64').subarray(-16));
const ctOnly = Buffer.from(ngv.ct, 'base64').subarray(0, -16);
const decBack = Buffer.concat([decipher.update(ctOnly), decipher.final()]).toString('utf8');
if (decBack !== payloadStr) throw new Error('Self decrypt verification failed');

fs.writeFileSync('index.html', outHtml, 'utf8');
console.log('OK rebuilt index.html bytes=' + Buffer.byteLength(outHtml, 'utf8') + ' build=orig-2026-12-28-r5');
