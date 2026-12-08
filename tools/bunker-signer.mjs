// NIP-46 ("bunker") signing for the publisher: the release key stays on a remote
// signer (a Heartwood, say) and this machine only ever holds a NIP-46 CLIENT key.
//
// What this module guarantees:
//  * the bunker URI, its connect secret and the client secret key are never printed,
//    logged or put in an error message (errors name where the URI came from, never
//    what it says; redactor() scrubs anything that slips through);
//  * the client key is persisted per bunker pubkey, mode 0600, so a signer with
//    per-client permissions (Heartwood binds a client by its pubkey) remembers this
//    publisher across runs instead of asking to pair a new client every time;
//  * the connect secret is sent once, on the first connection, and is never stored;
//  * every wait has a deadline, and a failure says which one it was: the signer is
//    UNREACHABLE (no relay took the request, or nothing answered a ping), REFUSED
//    (the signer replied with an error), or TIMED OUT (it was reachable but nobody
//    approved in time).
import { generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import { v2 as nip44 } from 'nostr-tools/nip44';
import { BunkerSigner } from 'nostr-tools/nip46';
import { SimplePool } from 'nostr-tools/pool';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { SOFTWARE_RELEASE_KIND } from './release-helpers.mjs';

/**
 * The permissions the publisher's NIP-46 client needs, and all it asks for: read the
 * signer's public key (the pin check) and sign release announcements (kind 30063).
 * Blossom upload authorisations are NOT signed by the bunker (see publish-release.mjs).
 */
export const PUBLISHER_PERMS = ['get_public_key', `sign_event:${SOFTWARE_RELEASE_KIND}`];
/** The name the publisher gives itself in `connect` (a signer may label the pairing with it). */
export const CLIENT_NAME = 'nostr-release-kit publisher';
/**
 * How long to wait for a person to approve. Heartwood itself gives up after 30 s and
 * replies "timeout"; a guardian ("away") approval can take longer, hence the margin.
 */
export const DEFAULT_APPROVAL_TIMEOUT_SECS = 120;
/**
 * The largest encrypted request content sent (Heartwood's NIP-46 content limit). A
 * kind-30063 announcement is far below it; one over it is refused before it is sent.
 */
export const MAX_REQUEST_CONTENT_BYTES = 12288;
/** Wait between retries when the signer says it is busy with another approval. */
export const BUSY_RETRY_MS = 5000;
/** How long a ping may take before the signer counts as unreachable. */
export const REACH_TIMEOUT_SECS = 30;

const HEX64 = /^[0-9a-f]{64}$/;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/** A signer failure. `kind` is 'unreachable' | 'refused' | 'timeout' | 'mismatch' | 'bad-event' | 'config'. */
export class SignerError extends Error {
	constructor(kind, message) {
		super(message);
		this.name = 'SignerError';
		this.kind = kind;
	}
}

/**
 * Parse a `bunker://<signer-pubkey>?relay=wss://…&relay=…[&secret=…]` URI. `source`
 * says where it came from ("$SIGN_WITH", "the signer file …") and is all an error
 * names: nothing of the URI itself is ever echoed. Relays must be wss:// (ws:// only
 * on a loopback host, for a relay on this machine). Throws SignerError('config').
 */
export function parseBunkerUri(text, source = 'the bunker URI') {
	const bad = (why) =>
		new SignerError('config', `${source} is not a usable bunker URI (${why}); expected bunker://<64-hex signer pubkey>?relay=wss://…[&secret=…]`);
	const t = typeof text === 'string' ? text.trim() : '';
	if (!t.startsWith('bunker://')) throw bad(t.startsWith('nsec') || HEX64.test(t) ? 'it looks like a secret key, not a bunker URI; a local key belongs in key_file' : 'it does not start with bunker://');
	if (/[\s\x00-\x1f]/.test(t)) throw bad('it contains whitespace or control characters');
	const m = /^bunker:\/\/([0-9a-f]{64})(?:\?(.*))?$/.exec(t);
	if (!m) throw bad('the signer pubkey must be 64 lowercase hex characters');
	const qs = new URLSearchParams(m[2] ?? '');
	const relays = [];
	for (const r of qs.getAll('relay')) {
		let u;
		try {
			u = new URL(r);
		} catch {
			throw bad('a relay is not a URL');
		}
		const local = u.protocol === 'ws:' && LOOPBACK.has(u.hostname);
		if (u.protocol !== 'wss:' && !local) throw bad('every relay must be wss:// (ws:// only on localhost)');
		if (u.username || u.password || u.search || u.hash) throw bad('a relay must not carry credentials, a query or a fragment');
		const s = u.toString().replace(/\/$/, '');
		if (!relays.includes(s)) relays.push(s);
	}
	if (relays.length === 0) throw bad('it names no relay');
	const secret = qs.get('secret');
	return { pubkey: m[1], relays, secret: secret === null || secret === '' ? null : secret };
}

/**
 * A function that replaces every sensitive string (the raw URI, its secret, raw and
 * URL-encoded) in a message with [redacted]. Strings shorter than 4 characters are not
 * scrubbed (they would mangle ordinary text and protect nothing).
 */
export function redactor(...sensitive) {
	const needles = new Set();
	for (const s of sensitive) {
		if (typeof s !== 'string' || s.length < 4) continue;
		needles.add(s);
		needles.add(s.trim());
		needles.add(encodeURIComponent(s));
	}
	const list = [...needles].filter((s) => s.length >= 4).sort((a, b) => b.length - a.length);
	return (msg) => {
		let out = String(msg);
		for (const n of list) out = out.split(n).join('[redacted]');
		return out;
	};
}

/** `~/x` → home/x. */
function expandHome(p) {
	return p.startsWith('~/') ? join(homedir(), p.slice(2)) : p;
}

/** Refuse a file group or others can read; say so without printing any of it. */
function assertPrivateFile(path, what) {
	if (process.platform === 'win32') return;
	const mode = statSync(path).mode & 0o777;
	if ((mode & 0o077) !== 0)
		throw new SignerError(
			'config',
			`${path} is readable by group or others (mode ${mode.toString(8).padStart(3, '0')}); ${what} must be mode 0600 or stricter: chmod 600 it`
		);
}

/**
 * The bunker URI for a config: the environment variable it names (signer_env) when set
 * and non-empty, else its signer_file (mode 0600 or stricter). Returns
 * `{ uri, source }`; `source` is what an error may name.
 */
export function readBunkerUri(cfg, env = process.env) {
	if (cfg.signerEnv && env[cfg.signerEnv]) return { uri: env[cfg.signerEnv], source: `$${cfg.signerEnv}` };
	if (cfg.signerFile) {
		const path = expandHome(cfg.signerFile);
		if (!existsSync(path)) throw new SignerError('config', `no signer file at ${path}`);
		assertPrivateFile(path, 'a file holding a bunker URI');
		return { uri: readFileSync(path, 'utf8'), source: `the signer file ${path}` };
	}
	throw new SignerError(
		'config',
		`no bunker URI: set the ${cfg.signerEnv ?? 'signer_env'} environment variable or signer_file in the config`
	);
}

/** Where the client key for one bunker lives: $XDG_CONFIG_HOME (default ~/.config)/nostr-release-kit/nip46-clients/<pubkey>.json. */
export function clientStatePath(bunkerPubkey, env = process.env) {
	if (!HEX64.test(bunkerPubkey)) throw new Error('internal error: bad bunker pubkey');
	const base = env.XDG_CONFIG_HOME && env.XDG_CONFIG_HOME.startsWith('/') ? env.XDG_CONFIG_HOME : join(homedir(), '.config');
	return join(base, 'nostr-release-kit', 'nip46-clients', `${bunkerPubkey}.json`);
}

function writePrivateJson(path, value) {
	// Only a directory made here gets 0700 (never chmod one that was already there).
	const dir = dirname(path);
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true, mode: 0o700 });
		chmodSync(dir, 0o700);
	}
	const tmp = `${path}.${process.pid}.tmp`;
	writeFileSync(tmp, JSON.stringify(value) + '\n', { mode: 0o600, flag: 'wx' });
	chmodSync(tmp, 0o600);
	renameSync(tmp, path);
}

/**
 * The NIP-46 client key for `bunkerPubkey`, made (and saved, mode 0600) on first use.
 * `connected` is false until a connect has succeeded with it, so a run that died
 * mid-pairing pairs again with the same key. The file holds no connect secret.
 */
export function loadClientState(bunkerPubkey, env = process.env) {
	const path = clientStatePath(bunkerPubkey, env);
	if (existsSync(path)) {
		assertPrivateFile(path, 'the NIP-46 client key file');
		let raw;
		try {
			raw = JSON.parse(readFileSync(path, 'utf8'));
		} catch {
			throw new SignerError('config', `${path} is not valid JSON; remove it to pair this publisher with the signer again`);
		}
		if (raw?.version !== 1 || raw.bunker_pubkey !== bunkerPubkey || !HEX64.test(raw.client_secret_key ?? ''))
			throw new SignerError('config', `${path} is not a client key file for this bunker; remove it to pair again`);
		return { path, sk: Uint8Array.from(Buffer.from(raw.client_secret_key, 'hex')), connected: raw.connected === true, created: false };
	}
	const sk = generateSecretKey();
	writePrivateJson(path, { version: 1, bunker_pubkey: bunkerPubkey, client_secret_key: Buffer.from(sk).toString('hex'), connected: false });
	return { path, sk, connected: false, created: true };
}

/** Record that the client key in `state` has completed a connect. */
export function markConnected(state, bunkerPubkey) {
	writePrivateJson(state.path, { version: 1, bunker_pubkey: bunkerPubkey, client_secret_key: Buffer.from(state.sk).toString('hex'), connected: true });
	state.connected = true;
}

/** A bunker's error text, shortened and stripped of control characters before it is shown. */
function signerText(s) {
	return String(s).replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 200);
}

/**
 * Sort a signer's error reply. Heartwood replies "timeout" when its own approval wait
 * (30 s) lapses, "user denied" on a refusal at the device, "unauthorised" when the
 * client or kind is outside its slot policy, and "signer is busy …" when its approval
 * queue is full.
 */
export function classifySignerReply(text) {
	const t = String(text).toLowerCase();
	if (/\bbusy\b/.test(t)) return 'busy';
	if (/time(d)?[ -]?out/.test(t)) return 'timeout';
	return 'refused';
}

/**
 * The NIP-44 content one request would carry, measured with a throwaway conversation
 * key (the length depends only on the plaintext). Throws before anything is sent when
 * it is over MAX_REQUEST_CONTENT_BYTES.
 */
export function checkRequestSize(method, params) {
	const plain = JSON.stringify({ id: 'x'.repeat(24), method, params });
	const key = nip44.utils.getConversationKey(generateSecretKey(), getPublicKey(generateSecretKey()));
	const size = nip44.encrypt(plain, key).length;
	if (size > MAX_REQUEST_CONTENT_BYTES)
		throw new SignerError('config', `the ${method} request would be ${size} bytes encrypted, over the signer's ${MAX_REQUEST_CONTENT_BYTES}-byte limit; shorten the release notes`);
}

/**
 * One NIP-46 request with a deadline. An error reply is REFUSED (or TIMEOUT when the
 * signer says its own approval wait ran out); "busy" is retried every BUSY_RETRY_MS
 * until the deadline; any other failure means no relay took the request
 * (UNREACHABLE); no answer by the deadline is TIMEOUT, with `onTimeout`'s message.
 */
async function request(signer, method, params, timeoutMs, onTimeout, log = () => {}, busyRetryMs = BUSY_RETRY_MS) {
	checkRequestSize(method, params);
	const until = Date.now() + timeoutMs;
	for (;;) {
		let timer;
		const deadline = new Promise((_, reject) => {
			timer = setTimeout(() => reject(new SignerError('timeout', onTimeout)), Math.max(0, until - Date.now()));
		});
		try {
			return await Promise.race([signer.sendRequest(method, params), deadline]);
		} catch (err) {
			if (err instanceof SignerError) throw err;
			if (typeof err !== 'string')
				throw new SignerError('unreachable', `signer unreachable: no bunker relay accepted the ${method} request`);
			const kind = classifySignerReply(err);
			if (kind === 'busy' && until - Date.now() > busyRetryMs) {
				log(`  the signer is busy with another approval; asking again in ${busyRetryMs / 1000} s`);
				await new Promise((r) => setTimeout(r, busyRetryMs));
				continue;
			}
			if (kind === 'timeout')
				throw new SignerError('timeout', `timed out: the signer gave up waiting for approval of ${method} (${signerText(err)}); nobody approved it on the device in time`);
			throw new SignerError('refused', `the signer refused ${method}: ${signerText(err)}`);
		} finally {
			clearTimeout(timer);
		}
	}
}

/**
 * Connect to a bunker. Steps, each bounded:
 *   1. ping (REACH_TIMEOUT_SECS, or less): any reply, even an error, proves the signer
 *      is there; silence is "unreachable";
 *   2. on the first run with this client key only: connect with the URI's secret,
 *      PUBLISHER_PERMS and CLIENT_NAME; on success the client key is marked connected;
 *   3. get_public_key: the key the signer signs with (the caller pins it).
 *
 * Returns `{ pubkey, statePath, firstConnection, sign(template), close() }`.
 * Options: approvalTimeoutSecs; env (for XDG_CONFIG_HOME); log (progress lines);
 * pool (a SimplePool-compatible transport); busyRetryMs (for tests).
 */
export async function openBunker(
	bunker,
	{ approvalTimeoutSecs = DEFAULT_APPROVAL_TIMEOUT_SECS, env = process.env, log = console.log, pool, busyRetryMs = BUSY_RETRY_MS } = {}
) {
	const approvalMs = approvalTimeoutSecs * 1000;
	const reachMs = Math.min(REACH_TIMEOUT_SECS, approvalTimeoutSecs) * 1000;
	const state = loadClientState(bunker.pubkey, env);
	const ownPool = pool === undefined;
	const transport = pool ?? new SimplePool();
	// The secret goes in `connect` only, never into the pointer BunkerSigner keeps.
	const signer = BunkerSigner.fromBunker(state.sk, { pubkey: bunker.pubkey, relays: bunker.relays, secret: null }, {
		pool: transport,
		onauth: (url) => log(`the signer asks for approval at ${signerText(url)}`)
	});
	const close = async () => {
		await signer.close();
		if (ownPool) transport.close(bunker.relays);
	};
	const relayList = bunker.relays.join(' ');
	try {
		log(`signer: bunker ${bunker.pubkey} via ${relayList}`);
		// 1. Is anybody there?
		try {
			await request(signer, 'ping', [], reachMs, `signer unreachable: no answer to a ping on ${relayList} within ${reachMs / 1000} s (is the bunker running, on these relays, and speaking NIP-44? a NIP-04-only signer never answers)`);
		} catch (err) {
			if (err.kind === 'timeout') throw new SignerError('unreachable', err.message);
			if (err.kind !== 'refused') throw err; // an error reply still proves the signer is there
		}
		// 2. Pair, once per client key.
		const firstConnection = !state.connected;
		if (firstConnection) {
			log(`signer: pairing this publisher (new NIP-46 client, asking for ${PUBLISHER_PERMS.join(',')}); approve on your signer if it asks`);
			await request(
				signer,
				'connect',
				[bunker.pubkey, bunker.secret ?? '', PUBLISHER_PERMS.join(','), JSON.stringify({ name: CLIENT_NAME })],
				approvalMs,
				`timed out: the signer did not accept the connection within ${approvalTimeoutSecs} s`,
				log
			);
			markConnected(state, bunker.pubkey);
			log(`signer: paired; the client key is kept in ${state.path} (mode 0600) so later runs reuse this pairing`);
		}
		// 3. Whose key is it?
		const pubkey = await request(signer, 'get_public_key', [], approvalMs, `timed out: the signer did not return its public key within ${approvalTimeoutSecs} s`);
		if (typeof pubkey !== 'string' || !HEX64.test(pubkey)) throw new SignerError('bad-event', 'the signer returned something that is not a 64-hex public key');

		const sign = async (template, describe = `kind ${template.kind}`) => {
			log(`APPROVE ON YOUR SIGNER: ${describe} (waiting up to ${approvalTimeoutSecs} s)`);
			const started = Date.now();
			const reminder = setInterval(() => {
				const left = Math.max(0, Math.round((approvalMs - (Date.now() - started)) / 1000));
				log(`  still waiting for approval on the signer (${left} s left)`);
			}, 30_000);
			let raw;
			try {
				raw = await request(
					signer,
					'sign_event',
					[JSON.stringify(template)],
					approvalMs,
					`timed out: nobody approved the signature on the signer within ${approvalTimeoutSecs} s (raise signer_timeout_secs if you need longer)`,
					log,
					busyRetryMs
				);
			} catch (err) {
				if (err.kind === 'refused' && !firstConnection)
					err.message += ` (if this publisher's pairing was removed on the signer, delete ${state.path} and run again with a bunker URI that carries a fresh connect secret)`;
				throw err;
			} finally {
				clearInterval(reminder);
			}
			try {
				return JSON.parse(raw);
			} catch {
				throw new SignerError('bad-event', 'the signer returned a sign_event result that is not JSON');
			}
		};
		return { pubkey, statePath: state.path, firstConnection, sign, close };
	} catch (err) {
		await close();
		throw err;
	}
}
