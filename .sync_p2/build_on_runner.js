const fs = require('fs');
const crypto = require('crypto');
const zlib = require('zlib');

const cleanExpected = [
  '60b1fafdef53ce0e2fec6f2820a837bd5094cd3524dc2013a5a7ef084660046c',
  'e008420b5f0cdc9a171475399c41c8db07b05e67c206c627fdf042cbb2e70ca7',
  '5c98faacbf15a4072a4c63f78779da5acb762329b1f3713467bce54a7bcb3432',
  '44eadf72c16f8e177593c2593658a33d47eae27c482d010da9c0f1ad9659ebae',
  '0a712045a88a1bb93ed259288bdef28d31d34ec86ba7de44b1e421ab14e0f1ef',
  'bd1fe607cbab792520e49388ccf0926499234c5a1463a6aa4f56ec746e5905ba',
  'e0dfffeaa32883da9675250107ca7e4b5f74ab810eb750ce05bbf757304525da',
  'cf566471947a3ad73a2cb4d6d6c06ad56d2eaec30fc8dad0d40f5197b2ac3ae8'
];

const files = fs.readdirSync('.sync_p2').filter(f => /^part_\d+$/.test(f)).sort();
if (files.length !== 8) throw new Error('Expected 8 part files, found ' + files.length);

let b64 = '';
files.forEach((f, i) => {
  const clean = fs.readFileSync('.sync_p2/' + f, 'utf8').replace(/\s+/g, '');
  const h = crypto.createHash('sha256').update(clean).digest('hex');
  if (h !== cleanExpected[i]) throw new Error(f + ' hash mismatch: ' + h);
  b64 += clean;
});

const payloadJson = JSON.parse(zlib.gunzipSync(Buffer.from(b64, 'base64')).toString('utf8'));
const html0 = payloadJson.html;
const js0 = payloadJson.js;
if (crypto.createHash('sha256').update(js0).digest('hex') !== '8d04ea8e9652777b8e7782b1c46f903241de03d58de83da92757516b20c8e14c') throw new Error('js hash mismatch');
if (crypto.createHash('sha256').update(html0).digest('hex') !== '334fd628825376576d3f04d93ae31097fa413b4337c429487b17bee9e2e510cb') throw new Error('html hash mismatch');

const password = process.env.SYNC_PASSWORD || '307666';
const salt = Buffer.from('Ce12ENNrQHHREzvSowln4g==', 'base64');
const key = crypto.pbkdf2Sync(password, salt, 310000, 32, 'sha256');
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const plain = JSON.stringify({ html: html0, js: js0 });
let enc = cipher.update(plain, 'utf8');
enc = Buffer.concat([enc, cipher.final(), cipher.getAuthTag()]);
const vault = {
  v: 1,
  salt: salt.toString('base64'),
  iv: iv.toString('base64'),
  data: enc.toString('base64'),
  iter: 310000
};

let page = fs.readFileSync('index.html', 'utf8');
const m = page.match(/\b(?:let|const)\s+VAULT\s*=\s*\{/);
if (!m) throw new Error('VAULT declaration not found');
const start = m.index;
const end = page.indexOf('\n', start);
if (end < 0) throw new Error('VAULT line end not found');
page = page.slice(0, start) + 'let VAULT = ' + JSON.stringify(vault) + ';' + page.slice(end);
page = page.replace(/<meta name="build" content="[^"]*">/, '<meta name="build" content="orig-2026-12-28-r5">');
if (!page.includes('<meta name="build" content="orig-2026-12-28-r5">')) throw new Error('build meta update failed');
fs.writeFileSync('index.html', page);
console.log('OK rebuilt index.html bytes=' + Buffer.byteLength(page, 'utf8') + ' build=orig-2026-12-28-r5');
