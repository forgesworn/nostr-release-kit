// NIP-46 (bunker) signing. Every key here is a throwaway; the bunker is the in-process
// fake in fake-bunker.mjs (a loopback relay speaking real NIP-44 NIP-46).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { finalizeEvent, generateSecretKey, getPublicKey, verifyEvent } from 'nostr-tools/pure';
import { startFakeBunker } from './fake-bunker.mjs';
import {
	CLIENT_NAME,
	MAX_REQUEST_CONTENT_BYTES,
	PUBLISHER_PERMS,
	SignerError,
	checkRequestSize,
	classifySignerReply,
	clientStatePath,
	loadClientState,
	openBunker,
	parseBunkerUri,
	readBunkerUri,
	redactor
} from './bunker-signer.mjs';
import { buildReleaseEvent, checkSignedEvent, loadConfig } from './release-helpers.mjs';

const PUBLISHER = new URL('./publish-release.mjs', import.meta.url).pathname;
const SECRET = 'connect-secret-5f1c9a0b'; // a throwaway connect secret, not a real one
const vector = JSON.parse(readFileSync(new URL('../vectors/publisher-event.json', import.meta.url), 'utf8'));
const quiet = () => {};

const tmp = (t) => {
	const dir = mkdtempSync(join(tmpdir(), 'nrk-bunker-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	return dir;
};

/** Run the CLI without blocking this process (the fake bunker lives here). */
function runCli(args, env) {
	return new Promise((resolve) => {
		const child = spawn(process.execPath, [PUBLISHER, ...args], { env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env } });
		let out = '';
		child.stdout.on('data', (d) => (out += d));
		child.stderr.on('data', (d) => (out += d));
		const timer = setTimeout(() => child.kill('SIGKILL'), 30_000);
		child.on('close', (status) => {
			clearTimeout(timer);
			resolve({ status, out });
		});
	});
}

const baseConfig = (extra) => ({ channel: 'exampleapp-android-apk', package: 'org.example.app', ...extra });

function writeConfig(dir, extra) {
	const path = join(dir, 'release.json');
	writeFileSync(path, JSON.stringify(baseConfig(extra)));
	return path;
}

const template = () =>
	buildReleaseEvent({
		channel: 'exampleapp-android-apk',
		versionName: '0.2.0',
		versionCode: 2000,
		sha256: 'a'.repeat(64),
		sizeBytes: 1234,
		urls: [`https://blossom.example.com/${'a'.repeat(64)}.apk`],
		certSha256: 'c'.repeat(64),
		notes: 'test',
		createdAt: 1791886220
	});

// ---------------------------------------------------------------- URI and config

test('a bunker URI is parsed; relays must be wss (ws only on loopback)', () => {
	const pk = 'f'.repeat(64);
	const b = parseBunkerUri(`bunker://${pk}?relay=wss%3A%2F%2Frelay.example.com&relay=wss://relay2.example.com/&secret=${SECRET}`);
	assert.deepEqual(b, { pubkey: pk, relays: ['wss://relay.example.com', 'wss://relay2.example.com'], secret: SECRET });
	assert.equal(parseBunkerUri(`bunker://${pk}?relay=ws://127.0.0.1:7777`).secret, null);
	for (const bad of [
		`bunker://${pk}`,
		`bunker://${pk}?relay=ws://relay.example.com`,
		`bunker://${pk}?relay=https://relay.example.com`,
		`bunker://${'F'.repeat(64)}?relay=wss://r.example.com`,
		`bunker://${pk}?relay=wss://user:pw@r.example.com`,
		'nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
		'a'.repeat(64),
		''
	]) {
		assert.throws(() => parseBunkerUri(`${bad}${bad.includes('?') ? `&secret=${SECRET}` : ''}`, '$SIGN_WITH'), (err) => {
			assert.ok(err instanceof SignerError && err.kind === 'config', bad);
			assert.match(err.message, /\$SIGN_WITH/);
			assert.ok(!err.message.includes(SECRET) && (bad === '' || !err.message.includes(bad)), `echoed: ${err.message}`);
			return true;
		});
	}
});

test('the redactor scrubs the URI and its secret, raw and URL-encoded', () => {
	const secret = 'se cret/+=';
	const uri = `bunker://${'f'.repeat(64)}?relay=wss://r.example.com&secret=${encodeURIComponent(secret)}`;
	const r = redactor(uri, secret);
	const out = r(`failed: ${uri} / ${secret} / ${encodeURIComponent(secret)}`);
	assert.ok(!out.includes(secret) && !out.includes(encodeURIComponent(secret)) && !out.includes(uri), out);
	assert.equal(r('nothing sensitive'), 'nothing sensitive');
});

test('a config names exactly one kind of signer, and the bunker fields are validated', () => {
	const bunker = loadConfig(baseConfig({ signer_env: 'SIGN_WITH' }));
	assert.equal(bunker.signerSource, 'bunker');
	assert.equal(bunker.signerEnv, 'SIGN_WITH');
	assert.equal(bunker.signerTimeoutSecs, 120);
	assert.equal(loadConfig(baseConfig({ key_file: '~/k.hex' })).signerSource, 'key');
	assert.equal(loadConfig(baseConfig({})).signerSource, null);
	assert.equal(loadConfig(baseConfig({ signer_file: '~/b', signer_timeout_secs: 90 })).signerTimeoutSecs, 90);
	assert.throws(() => loadConfig(baseConfig({ key_file: '~/k', signer_env: 'SIGN_WITH' })), /exactly one signer/);
	assert.throws(() => loadConfig(baseConfig({ key_file_env: 'K', signer_file: '~/b' })), /exactly one signer/);
	assert.throws(() => loadConfig(baseConfig({ signer_env: 'S', signer_timeout_secs: 0 })), /signer_timeout_secs/);
	assert.throws(() => loadConfig(baseConfig({ signer_env: 'S', signer_timeout_secs: 1.5 })), /signer_timeout_secs/);
	assert.throws(() => loadConfig(baseConfig({ key_file: '~/k', signer_timeout_secs: 60 })), /only applies/);
	assert.throws(() => loadConfig(baseConfig({ signer_env: '' })), /non-empty/);
});

test('the bunker URI comes from the named variable, else a 0600 signer file', { skip: process.platform === 'win32' }, (t) => {
	const dir = tmp(t);
	const file = join(dir, 'bunker.uri');
	const uri = `bunker://${'f'.repeat(64)}?relay=wss://r.example.com&secret=${SECRET}`;
	writeFileSync(file, uri + '\n', { mode: 0o644 });
	chmodSync(file, 0o644);
	const cfg = loadConfig(baseConfig({ signer_env: 'SIGN_WITH', signer_file: file }));
	assert.deepEqual(readBunkerUri(cfg, { SIGN_WITH: 'from-env' }), { uri: 'from-env', source: '$SIGN_WITH' });
	assert.throws(() => readBunkerUri(cfg, {}), (err) => /mode 644/.test(err.message) && !err.message.includes(SECRET));
	chmodSync(file, 0o600);
	assert.equal(readBunkerUri(cfg, {}).uri.trim(), uri);
	assert.throws(() => readBunkerUri(loadConfig(baseConfig({ signer_env: 'SIGN_WITH' })), {}), /set the SIGN_WITH environment variable/);
});

test('the publisher asks for exactly get_public_key and kind-30063 signing', () => {
	assert.deepEqual(PUBLISHER_PERMS, ['get_public_key', 'sign_event:30063']);
});

test("Heartwood's error replies are sorted into refused, timed out and busy", () => {
	assert.equal(classifySignerReply('user denied'), 'refused');
	assert.equal(classifySignerReply('unauthorised'), 'refused');
	assert.equal(classifySignerReply('timeout'), 'timeout');
	assert.equal(classifySignerReply('signer is busy with another approval; retry shortly'), 'busy');
});

test('a request too large for the signer is refused before it is sent', () => {
	checkRequestSize('sign_event', [JSON.stringify(template())]);
	const big = { ...template(), content: 'x'.repeat(MAX_REQUEST_CONTENT_BYTES) };
	assert.throws(() => checkRequestSize('sign_event', [JSON.stringify(big)]), /over the signer's 12288-byte limit/);
});

// ---------------------------------------------------------------- signed-event check

test('a signed event must be exactly the template, from the pinned key, with a valid signature (shared vector)', () => {
	const { event, pubkey } = vector;
	const tpl = { kind: event.kind, created_at: event.created_at, tags: event.tags, content: event.content };
	assert.equal(checkSignedEvent({ ...event }, tpl, pubkey, verifyEvent).id, event.id);
	assert.throws(() => checkSignedEvent({ ...event }, tpl, 'f'.repeat(64), verifyEvent), /not the release key/);
	assert.throws(() => checkSignedEvent({ ...event, sig: '0'.repeat(128) }, tpl, pubkey, verifyEvent), /does not verify/);
	assert.throws(() => checkSignedEvent({ ...event, content: 'other' }, tpl, pubkey, verifyEvent), /changed the event's content/);
	assert.throws(() => checkSignedEvent({ ...event, tags: event.tags.slice(1) }, tpl, pubkey, verifyEvent), /changed the event's tags/);
	assert.throws(() => checkSignedEvent({ ...event, extra: 1 }, tpl, pubkey, verifyEvent), /unexpected fields/);
	assert.throws(() => checkSignedEvent(null, tpl, pubkey, verifyEvent), /no event/);
	// Re-signed by someone else with the same body: valid signature, wrong key.
	const other = finalizeEvent(tpl, generateSecretKey());
	assert.throws(() => checkSignedEvent(other, tpl, pubkey, verifyEvent), /not the release key/);
});

// ---------------------------------------------------------------- talking to a bunker

test('pairs once with the secret and the perms, then signs as the user key', async (t) => {
	const fb = await startFakeBunker({ requiredSecret: SECRET });
	t.after(fb.close);
	const env = { XDG_CONFIG_HOME: tmp(t) };
	const b = await openBunker(parseBunkerUri(fb.uri(SECRET)), { env, log: quiet, approvalTimeoutSecs: 5 });
	t.after(b.close);
	assert.equal(b.pubkey, fb.userPubkey);
	assert.notEqual(b.pubkey, fb.bunkerPubkey); // the pin is on get_public_key, not the URI's pubkey
	assert.equal(b.firstConnection, true);
	assert.deepEqual(fb.state.connects.map((c) => [c.secret, c.perms, JSON.parse(c.metadata).name]), [[SECRET, 'get_public_key,sign_event:30063', CLIENT_NAME]]);
	const tpl = template();
	const ev = checkSignedEvent(await b.sign(tpl), tpl, fb.userPubkey, verifyEvent);
	assert.equal(ev.pubkey, fb.userPubkey);
	// The persisted client key file: 0600, the client key only, no connect secret.
	const path = clientStatePath(fb.bunkerPubkey, env);
	assert.equal(b.statePath, path);
	if (process.platform !== 'win32') assert.equal(statSync(path).mode & 0o777, 0o600);
	const saved = readFileSync(path, 'utf8');
	assert.ok(!saved.includes(SECRET));
	assert.equal(JSON.parse(saved).connected, true);
	assert.equal(getPublicKey(Uint8Array.from(Buffer.from(JSON.parse(saved).client_secret_key, 'hex'))), fb.state.connects[0].client);
});

test('the client key persists: a second run reuses it, sends no connect and no secret', async (t) => {
	const fb = await startFakeBunker({ requiredSecret: SECRET });
	t.after(fb.close);
	const env = { XDG_CONFIG_HOME: tmp(t) };
	const first = await openBunker(parseBunkerUri(fb.uri(SECRET)), { env, log: quiet, approvalTimeoutSecs: 5 });
	await first.close();
	const second = await openBunker(parseBunkerUri(fb.uri(SECRET)), { env, log: quiet, approvalTimeoutSecs: 5 });
	t.after(second.close);
	assert.equal(second.firstConnection, false);
	assert.equal(fb.state.connects.length, 1, 'connect (and its secret) only on the first run');
	const clients = new Set(fb.state.requests.map((r) => r.client));
	assert.equal(clients.size, 1, 'one client key across both runs');
	await second.sign(template()); // still bound: the bunker signs for it
	assert.ok(!fb.state.requests.filter((r) => r.method !== 'connect').some((r) => JSON.stringify(r.params).includes(SECRET)));
});

test('a pairing that died before connect finished pairs again with the same key', async (t) => {
	const fb = await startFakeBunker({ requiredSecret: SECRET });
	t.after(fb.close);
	const env = { XDG_CONFIG_HOME: tmp(t) };
	await assert.rejects(openBunker(parseBunkerUri(fb.uri('wrong-secret')), { env, log: quiet, approvalTimeoutSecs: 5 }), (err) => err.kind === 'refused');
	const state = loadClientState(fb.bunkerPubkey, env);
	assert.equal(state.connected, false);
	const b = await openBunker(parseBunkerUri(fb.uri(SECRET)), { env, log: quiet, approvalTimeoutSecs: 5 });
	t.after(b.close);
	assert.equal(fb.state.connects.length, 2);
	assert.equal(fb.state.connects[0].client, fb.state.connects[1].client);
});

test('a loose client key file is refused', { skip: process.platform === 'win32' }, async (t) => {
	const env = { XDG_CONFIG_HOME: tmp(t) };
	const pk = 'f'.repeat(64);
	loadClientState(pk, env);
	chmodSync(clientStatePath(pk, env), 0o644);
	assert.throws(() => loadClientState(pk, env), /mode 644/);
});

for (const [mode, kind, pattern] of [
	['refuse', 'refused', /refused sign_event: user denied/],
	['device-timeout', 'timeout', /gave up waiting for approval/],
	['silent-sign', 'timeout', /nobody approved the signature on the signer within 1 s/]
]) {
	test(`signing: a bunker that answers "${mode}" is reported as ${kind}`, async (t) => {
		const fb = await startFakeBunker({ mode });
		t.after(fb.close);
		const b = await openBunker(parseBunkerUri(fb.uri()), { env: { XDG_CONFIG_HOME: tmp(t) }, log: quiet, approvalTimeoutSecs: 1 });
		t.after(b.close);
		await assert.rejects(b.sign(template()), (err) => {
			assert.ok(err instanceof SignerError);
			assert.equal(err.kind, kind);
			assert.match(err.message, pattern);
			return true;
		});
	});
}

test('a busy signer is asked again, and the signature arrives', async (t) => {
	const fb = await startFakeBunker({ mode: 'busy-once' });
	t.after(fb.close);
	const lines = [];
	const b = await openBunker(parseBunkerUri(fb.uri()), { env: { XDG_CONFIG_HOME: tmp(t) }, log: (l) => lines.push(l), approvalTimeoutSecs: 5, busyRetryMs: 100 });
	t.after(b.close);
	const tpl = template();
	checkSignedEvent(await b.sign(tpl), tpl, fb.userPubkey, verifyEvent);
	assert.ok(lines.some((l) => /busy/.test(l)));
	assert.equal(fb.state.requests.filter((r) => r.method === 'sign_event').length, 2);
});

test('a bunker that never answers is unreachable, not a refusal', async (t) => {
	const fb = await startFakeBunker({ mode: 'silent' });
	t.after(fb.close);
	await assert.rejects(openBunker(parseBunkerUri(fb.uri()), { env: { XDG_CONFIG_HOME: tmp(t) }, log: quiet, approvalTimeoutSecs: 1 }), (err) => {
		assert.equal(err.kind, 'unreachable');
		assert.match(err.message, /no answer to a ping/);
		return true;
	});
});

test('a relay that is down is unreachable', async (t) => {
	const fb = await startFakeBunker();
	const uri = fb.uri();
	await fb.close();
	await assert.rejects(openBunker(parseBunkerUri(uri), { env: { XDG_CONFIG_HOME: tmp(t) }, log: quiet, approvalTimeoutSecs: 2 }), (err) => err.kind === 'unreachable');
});

test('a bad signature or an altered event from the bunker is refused', async (t) => {
	for (const mode of ['bad-sig', 'altered']) {
		const fb = await startFakeBunker({ mode });
		t.after(fb.close);
		const b = await openBunker(parseBunkerUri(fb.uri()), { env: { XDG_CONFIG_HOME: tmp(t) }, log: quiet, approvalTimeoutSecs: 5 });
		t.after(b.close);
		const tpl = template();
		const returned = await b.sign(tpl);
		assert.throws(() => checkSignedEvent(returned, tpl, fb.userPubkey, verifyEvent), mode === 'bad-sig' ? /does not verify/ : /changed the event's content/);
	}
});

// ---------------------------------------------------------------- the CLI

test('--check-signer prints the public key and whether it is pinned; secrets never appear; the pairing sticks', async (t) => {
	const fb = await startFakeBunker({ requiredSecret: SECRET });
	t.after(fb.close);
	const dir = tmp(t);
	const xdg = join(dir, 'xdg');
	const uri = fb.uri(SECRET);
	const env = { SIGN_WITH: uri, XDG_CONFIG_HOME: xdg };

	const match = writeConfig(dir, { signer_env: 'SIGN_WITH', release_pubkey: fb.userPubkey, signer_timeout_secs: 5 });
	const r1 = await runCli(['--config', match, '--check-signer'], env);
	assert.equal(r1.status, 0, r1.out);
	assert.match(r1.out, new RegExp(`signer pubkey \\(hex\\)  = ${fb.userPubkey}`));
	assert.match(r1.out, /matches release_pubkey/);
	const r2 = await runCli(['--config', match, '--check-signer'], env);
	assert.equal(r2.status, 0, r2.out);
	assert.equal(fb.state.connects.length, 1, 'the second run reuses the pairing');
	assert.equal(new Set(fb.state.requests.map((r) => r.client)).size, 1);
	assert.ok(!fb.state.requests.some((r) => r.method === 'sign_event'), '--check-signer signs nothing');

	const mismatch = writeConfig(dir, { signer_env: 'SIGN_WITH', release_pubkey: 'f'.repeat(64), signer_timeout_secs: 5 });
	const r3 = await runCli(['--config', mismatch, '--check-signer'], env);
	assert.equal(r3.status, 1, r3.out);
	assert.match(r3.out, /MISMATCH/);

	const clientSk = JSON.parse(readFileSync(clientStatePath(fb.bunkerPubkey, { XDG_CONFIG_HOME: xdg }), 'utf8')).client_secret_key;
	for (const out of [r1.out, r2.out, r3.out]) {
		for (const s of [SECRET, encodeURIComponent(SECRET), uri, clientSk]) assert.ok(!out.includes(s), `leaked into output:\n${out}`);
	}
});

test('CLI errors never echo the bunker URI or its secret', async (t) => {
	const dir = tmp(t);
	const cfg = writeConfig(dir, { signer_env: 'SIGN_WITH', release_pubkey: 'f'.repeat(64), signer_timeout_secs: 2 });
	const pk = 'e'.repeat(64);
	for (const uri of [
		`bunker://${pk}?relay=http://relay.example.com&secret=${SECRET}`, // malformed
		`bunker://${pk}?relay=ws%3A%2F%2F127.0.0.1%3A9&secret=${SECRET}` // nobody there
	]) {
		const r = await runCli(['--config', cfg, '--check-signer'], { SIGN_WITH: uri, XDG_CONFIG_HOME: join(dir, 'xdg') });
		assert.notEqual(r.status, 0);
		assert.ok(!r.out.includes(SECRET) && !r.out.includes(uri), r.out);
		assert.match(r.out, /\$SIGN_WITH|unreachable/);
	}
});

test('with a bunker config there is no local key to mint or print', async (t) => {
	const dir = tmp(t);
	const cfg = writeConfig(dir, { signer_env: 'SIGN_WITH' });
	for (const flag of ['--init-key', '--print-pubkey']) {
		const r = await runCli(['--config', cfg, flag], { SIGN_WITH: `bunker://${'e'.repeat(64)}?relay=wss://r.example.com&secret=${SECRET}` });
		assert.equal(r.status, 1, r.out);
		assert.match(r.out, /signs through a bunker/);
		assert.ok(!r.out.includes(SECRET));
	}
	const none = writeConfig(dir, {});
	const r = await runCli(['--config', none, '--check-signer'], {});
	assert.match(r.out, /names no signer/);
});

test('--dry-run with a bunker config signs with a throwaway key and contacts no bunker', { skip: process.platform === 'win32' }, async (t) => {
	const fb = await startFakeBunker();
	t.after(fb.close);
	const dir = tmp(t);
	// Stand-ins for aapt2 and apksigner: the publisher reads the APK's badging and certificate through them.
	const aapt2 = join(dir, 'aapt2');
	writeFileSync(aapt2, "#!/bin/sh\necho \"package: name='org.example.app' versionCode='2000' versionName='0.2.0'\"\n", { mode: 0o755 });
	const apksigner = join(dir, 'apksigner');
	writeFileSync(apksigner, `#!/bin/sh\necho "Signer #1 certificate SHA-256 digest: ${'c'.repeat(64)}"\n`, { mode: 0o755 });
	const apk = join(dir, 'app.apk');
	writeFileSync(apk, 'not really an apk');
	const cfg = writeConfig(dir, {
		signer_env: 'SIGN_WITH',
		release_pubkey: fb.userPubkey,
		expected_cert_sha256: 'c'.repeat(64),
		relays: ['wss://localhost:9'],
		mirrors: ['https://blossom.example.com']
	});
	const uri = fb.uri(SECRET);
	const r = await runCli(['--config', cfg, apk, '--version', '0.2.0', '--version-code', '2000', '--dry-run', '--allow-older'], {
		SIGN_WITH: uri,
		XDG_CONFIG_HOME: join(dir, 'xdg'),
		RELEASE_KIT_AAPT2: aapt2,
		RELEASE_KIT_APKSIGNER: apksigner
	});
	assert.equal(r.status, 0, r.out);
	assert.match(r.out, /DRY RUN: signing with a throwaway key/);
	const event = JSON.parse(r.out.slice(r.out.indexOf('{')));
	assert.ok(verifyEvent(event));
	assert.notEqual(event.pubkey, fb.userPubkey);
	assert.equal(fb.state.sockets, 0, 'the bunker relay was never contacted');
	assert.equal(existsSync(join(dir, 'xdg')), false, 'no client key was made');
	assert.ok(!r.out.includes(SECRET) && !r.out.includes(uri));
});

test('the publisher signs once, after the uploads, with the checked signer (source check)', () => {
	const src = readFileSync(PUBLISHER, 'utf8');
	assert.equal(src.match(/signer\.sign\(/g)?.length, 1, 'one signature per publish');
	assert.ok(src.indexOf('signer.sign(') > src.indexOf('uploadToBlossom(server'), 'signed after the mirrors');
	assert.ok(src.indexOf('signer.sign(') < src.indexOf('publishToRelay(r, event)'), 'the same event goes to every relay');
	assert.match(src, /checkSignedEvent\(signed, template, signer\.pubkey, verifyEvent\)/);
	assert.ok(src.indexOf('cfg.releasePubkey !== signer.pubkey') < src.indexOf('await publish('), 'pinned before anything is uploaded');
});
