const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

function grabVault(src) {
  const marker = 'let VAULT = ';
  const i = src.indexOf(marker);
  if (i < 0) throw new Error('VAULT marker not found');
  const start = src.indexOf('{', i + marker.length);
  let depth = 0, inStr = false, esc = false;
  for (let j = start; j < src.length; j++) {
    const ch = src[j];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
    } else {
      if (ch === '"') inStr = true;
      else if (ch === '{') depth++;
      else if (ch === '}') {
        depth--;
        if (depth === 0) return { obj: JSON.parse(src.slice(start, j + 1)), start, end: j + 1 };
      }
    }
  }
  throw new Error('VAULT unbalanced');
}

const dir = path.join(__dirname);
const names = fs.readdirSync(dir).filter(n => /^part_\d+$/.test(n)).sort();
if (names.length !== 5) throw new Error('expected 5 parts, got ' + names.length + ': ' + names.join(','));
const b64 = names.map(n => fs.readFileSync(path.join(dir, n), 'utf8').replace(/\s+/g, '')).join('');
const payloadStr = zlib.gunzipSync(Buffer.from(b64, 'base64')).toString('utf8');
const payload = JSON.parse(payloadStr);
const sha = s => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
if (sha(payload.js) !== '8d04ea8e9652777b8e7782b1c46f903241de03d58de83da92757516b20c8e14c') throw new Error('payload.js sha mismatch: ' + sha(payload.js));
if (sha(payload.html) !== '334fd628825376576d3f04d93ae31097fa413b4337c429487b17bee9e2e510cb') throw new Error('payload.html sha mismatch: ' + sha(payload.html));

const indexPath = path.resolve('index.html');
let html = fs.readFileSync(indexPath, 'utf8');
const v = grabVault(html);
if (v.obj.salt !== 'Ce12ENNrQHHREzvSowln4g==' || v.obj.iter !== 310000) throw new Error('unexpected salt/iter');
const saltBytes = Buffer.from(v.obj.salt, 'base64');
const key = crypto.pbkdf2Sync('307666', saltBytes, v.obj.iter, 32, 'sha256');
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const enc = Buffer.concat([cipher.update(payloadStr, 'utf8'), cipher.final()]);
const ct = Buffer.concat([enc, cipher.getAuthTag()]).toString('base64');
const newVault = { v: 1, iter: v.obj.iter, salt: v.obj.salt, iv: iv.toString('base64'), ct };
html = html.slice(0, v.start) + JSON.stringify(newVault) + html.slice(v.end);
html = html.replace(/<meta name="build" content="[^"]*">/, '<meta name="build" content="orig-2026-12-28-r5">');

const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
const back = Buffer.concat([d.update(Buffer.from(ct, 'base64').subarray(0, -16)), d.final(Buffer.from(ct, 'base64').subarray(-16))]).toString('utf8');
if (back !== payloadStr) throw new Error('self decrypt check failed');
fs.writeFileSync(indexPath, html);
console.log('OK rebuilt index.html bytes=' + Buffer.byteLength(html, 'utf8') + ' build=orig-2026-12-28-r5');
