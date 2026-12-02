import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { isSandboxLaunchError, launchBrowser } from '../scripts/browser_launch.ts';
import { resolveLocalFile } from '../scripts/local_files.ts';
import {
  isPublicAddress, pinnedLookup, resolvePublicAddress, safeImageMime,
} from '../scripts/net_guard.ts';

const scripts = fileURLToPath(new URL('../scripts/', import.meta.url));
const PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
  'base64',
);

function sandbox() {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'esh-sec-')));
  const root = path.join(dir, 'app');
  fs.mkdirSync(path.join(root, 'img'), { recursive: true });
  fs.writeFileSync(path.join(root, 'img', 'logo.png'), PNG);
  fs.writeFileSync(path.join(root, 'notes.txt'), 'NOT-AN-IMAGE');
  fs.writeFileSync(path.join(dir, 'secret.png'), 'OUTSIDE-ROOT-SECRET');
  fs.writeFileSync(path.join(dir, 'secret.txt'), 'OUTSIDE-ROOT-SECRET');
  fs.symlinkSync(path.join(dir, 'secret.png'), path.join(root, 'img', 'link.png'));
  fs.symlinkSync(path.join(root, 'notes.txt'), path.join(root, 'img', 'notes.png'));
  return { dir, root };
}

test('resolveLocalFile returns images inside the root', () => {
  const { root } = sandbox();
  const want = path.join(root, 'img', 'logo.png');
  assert.equal(resolveLocalFile('img/logo.png', root), want);
  assert.equal(resolveLocalFile('/img/logo.png', root), want);
  assert.equal(resolveLocalFile('img/logo.png?v=2#x', root), want);
});

test('resolveLocalFile refuses anything outside the root', () => {
  const { dir, root } = sandbox();
  assert.equal(resolveLocalFile('../secret.png', root), null);
  assert.equal(resolveLocalFile('img/../../secret.png', root), null);
  assert.equal(resolveLocalFile(path.join(dir, 'secret.png'), root), null);
  assert.equal(resolveLocalFile('img/link.png', root), null, 'symlink leaving the root');
  assert.equal(resolveLocalFile('/etc/hosts', root), null);
  assert.equal(resolveLocalFile('img/logo.png', ''), null, 'no root means no reads');
});

test('resolveLocalFile refuses non-image files', () => {
  const { root } = sandbox();
  assert.equal(resolveLocalFile('notes.txt', root), null);
  assert.equal(resolveLocalFile('img/notes.png', root), null, 'image-named symlink to a text file');
  assert.equal(resolveLocalFile('img', root), null);
  assert.equal(resolveLocalFile('img/missing.png', root), null);
});

test('post_process.ts inlines only confined images and leaves other attributes alone', () => {
  const { dir, root } = sandbox();
  const page = path.join(dir, 'page.html');
  const html = [
    '<img src="img/logo.png">',
    `<img src="${path.join(dir, 'secret.png')}">`,
    '<img src="../secret.png">',
    '<img src="img/link.png">',
    '<object data="../secret.txt"></object>',
    '<img data-src="img/logo.png">',
    '<div style="background:url(\'../secret.png\')"></div>',
    '<svg><image href="../secret.png"/></svg>',
  ].join('\n');
  fs.writeFileSync(page, html);
  execFileSync(process.execPath, [path.join(scripts, 'post_process.ts'), page, '--base-dir', root], { stdio: 'pipe' });
  const out = fs.readFileSync(page, 'utf8');
  assert.match(out, /<img src="data:image\/png;base64,/);
  assert.equal(out.match(/data:image/g).length, 1, 'exactly one file inlined');
  assert.ok(out.includes('<img data-src="img/logo.png">'), 'data-src untouched');
  const leaked = Buffer.from('OUTSIDE-ROOT-SECRET').toString('base64');
  assert.ok(!out.includes(leaked) && !out.includes('OUTSIDE-ROOT-SECRET'));
});

test('isPublicAddress blocks private, loopback, link-local and mapped addresses', () => {
  for (const a of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1',
    '169.254.169.254', '0.0.0.0', '100.64.0.1', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:10.0.0.1', '64:ff9b::7f00:1',
    '::127.0.0.1', '::7f00:1', '64:ff9b:1::a00:1', '2002:7f00:1::1', '2002:c0a8:101::',
    '2001:0:4136:e378:8000:63bf:3fff:fdd2', '2001:db8::1', 'fec0::1', 'not-an-ip', '']) {
    assert.equal(isPublicAddress(a), false, a);
  }
  for (const a of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '2606:4700:4700::1111', '2001:4860:4860::8888', '::ffff:8.8.8.8']) {
    assert.equal(isPublicAddress(a), true, a);
  }
});

test('resolvePublicAddress checks what the name resolves to, not how it is spelled', async () => {
  const to = (...addrs) => async () => addrs.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  assert.deepEqual(await resolvePublicAddress(new URL('https://cdn.example/a.png'), to('93.184.216.34')),
    { address: '93.184.216.34', family: 4 });
  await assert.rejects(resolvePublicAddress(new URL('http://internal.example/'), to('127.0.0.1')), /non-public/);
  await assert.rejects(resolvePublicAddress(new URL('http://meta.example/'), to('169.254.169.254')), /non-public/);
  await assert.rejects(resolvePublicAddress(new URL('http://mixed.example/'), to('93.184.216.34', '10.0.0.5')), /non-public/);
  await assert.rejects(resolvePublicAddress(new URL('http://v6.example/'), to('::1')), /non-public/);
  await assert.rejects(resolvePublicAddress(new URL('http://none.example/'), to()), /did not resolve/);
  const never = async () => { throw new Error('resolver must not run for literals'); };
  for (const u of ['http://127.0.0.1/', 'http://2130706433/', 'http://0x7f.1/', 'http://[::1]/',
    'http://[::ffff:127.0.0.1]/', 'http://192.168.0.10:8080/x.png', 'http://localhost./']) {
    await assert.rejects(resolvePublicAddress(new URL(u), u.includes('localhost') ? to('127.0.0.1') : never), /non-public/, u);
  }
  await assert.rejects(resolvePublicAddress(new URL('file:///etc/passwd'), never), /protocol/);
  await assert.rejects(resolvePublicAddress(new URL('ftp://example.com/a'), never), /protocol/);
});

test('pinnedLookup makes the request go to the checked address', async () => {
  const server = http.createServer((req, res) => res.end(`host=${req.headers.host}`));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const body = await new Promise((resolve, reject) => {
      http.get(`http://pinned.invalid:${port}/`, { lookup: pinnedLookup({ address: '127.0.0.1', family: 4 }) }, (res) => {
        let s = ''; res.on('data', (d) => (s += d)); res.on('end', () => resolve(s));
      }).on('error', reject);
    });
    assert.equal(body, `host=pinned.invalid:${port}`);
  } finally {
    server.close();
  }
});

test('safeImageMime only passes plain image types', () => {
  assert.equal(safeImageMime('image/png'), 'image/png');
  assert.equal(safeImageMime('IMAGE/SVG+XML; charset=utf-8'), 'image/svg+xml');
  assert.equal(safeImageMime(['image/webp', 'text/html']), 'image/webp');
  for (const bad of [undefined, '', 'text/html', 'image/png" onerror="alert(1)',
    "image/png');}</style><script>alert(1)</script>", 'image/', 'image/a b']) {
    assert.equal(safeImageMime(bad), 'image/jpeg', String(bad));
  }
});

test('launchBrowser keeps the sandbox unless the launch fails for a sandbox reason', async () => {
  const calls = [];
  const ok = await launchBrowser(async (args) => { calls.push(args); return 'browser'; }, ['--window-size=1,1']);
  assert.equal(ok, 'browser');
  assert.deepEqual(calls, [['--disable-dev-shm-usage', '--window-size=1,1']]);

  calls.length = 0;
  const warn = console.warn; console.warn = () => {};
  try {
    await launchBrowser(async (args) => {
      calls.push(args);
      if (calls.length === 1) throw new Error('Running as root without --no-sandbox is not supported');
      return 'browser';
    });
  } finally { console.warn = warn; }
  assert.equal(calls.length, 2);
  assert.ok(!calls[0].includes('--no-sandbox') && calls[1].includes('--no-sandbox'));

  await assert.rejects(launchBrowser(async () => { throw new Error('Could not find Chrome'); }), /Could not find Chrome/);
  assert.equal(isSandboxLaunchError(new Error('Could not find Chrome')), false);
});

test('the scripts use the guards and the old unsafe code is gone', () => {
  const read = (f) => fs.readFileSync(path.join(scripts, f), 'utf8');
  const snapshot = read('snapshot.ts');
  assert.match(snapshot, /launchBrowser\(/);
  assert.doesNotMatch(snapshot, /--no-sandbox/);
  const inline = read('extract_inline_html.ts');
  assert.match(inline, /resolvePublicAddress\(parsedUrl\)/);
  assert.match(inline, /lookup: pinnedLookup\(pinned\)/);
  assert.match(inline, /safeImageMime\(resp\.headers\['content-type'\]\)/);
  assert.match(inline, /escapeRawText\('style', inlined\)/);
  assert.doesNotMatch(inline, /isSafeUrl/);
  assert.doesNotMatch(read('post_process.ts'), /function resolveLocalFile/);
});
