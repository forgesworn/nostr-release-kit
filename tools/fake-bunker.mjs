// Test support (not a test file, not shipped behaviour): a minimal Nostr relay on a
// loopback WebSocket, with a fake NIP-46 bunker living inside it. Real NIP-44
// encryption, real event signatures, so the publisher's real BunkerSigner client (in
// this process or a spawned CLI) talks to it exactly as it would to a Heartwood
// bridge. Only throwaway keys are ever used.
//
// Bunker behaviour is set per test: `mode` is
//   'ok'       answer everything, sign with the user key
//   'refuse'   answer sign_event with the error "user denied"
//   'device-timeout'  answer sign_event with Heartwood's "timeout" error
//   'busy-once'  answer the first sign_event "signer is busy …", then sign
//   'silent-sign'  answer everything but sign_event (an approval nobody gives)
//   'silent'   answer nothing at all (the bunker is offline)
//   'bad-sig'  return the event with a corrupted signature
//   'altered'  sign an event whose content differs from the request
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { finalizeEvent, generateSecretKey, getPublicKey, verifyEvent } from 'nostr-tools/pure';
import { v2 as nip44 } from 'nostr-tools/nip44';

const NIP46_KIND = 24133;

function encodeFrame(text) {
	const payload = Buffer.from(text, 'utf8');
	const n = payload.length;
	const head = n < 126 ? Buffer.from([0x81, n]) : n < 65536 ? Buffer.from([0x81, 126, n >> 8, n & 255]) : null;
	if (!head) {
		const h = Buffer.alloc(10);
		h[0] = 0x81;
		h[1] = 127;
		h.writeBigUInt64BE(BigInt(n), 2);
		return Buffer.concat([h, payload]);
	}
	return Buffer.concat([head, payload]);
}

/** Parse as many complete client frames as `buf` holds. Returns { frames: [{op, data}], rest }. */
function decodeFrames(buf) {
	const frames = [];
	let off = 0;
	for (;;) {
		if (buf.length - off < 2) break;
		const op = buf[off] & 0x0f;
		const masked = (buf[off + 1] & 0x80) !== 0;
		let len = buf[off + 1] & 0x7f;
		let p = off + 2;
		if (len === 126) {
			if (buf.length < p + 2) break;
			len = buf.readUInt16BE(p);
			p += 2;
		} else if (len === 127) {
			if (buf.length < p + 8) break;
			len = Number(buf.readBigUInt64BE(p));
			p += 8;
		}
		const maskLen = masked ? 4 : 0;
		if (buf.length < p + maskLen + len) break;
		const mask = masked ? buf.subarray(p, p + 4) : null;
		const data = Buffer.from(buf.subarray(p + maskLen, p + maskLen + len));
		if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
		frames.push({ op, data });
		off = p + maskLen + len;
	}
	return { frames, rest: buf.subarray(off) };
}

function matches(filter, ev) {
	if (filter.kinds && !filter.kinds.includes(ev.kind)) return false;
	if (filter.authors && !filter.authors.includes(ev.pubkey)) return false;
	for (const [k, vals] of Object.entries(filter)) {
		if (!k.startsWith('#')) continue;
		const tag = k.slice(1);
		if (!ev.tags.some((t) => t[0] === tag && vals.includes(t[1]))) return false;
	}
	return true;
}

/**
 * Start a relay + bunker on 127.0.0.1 (a free port). Returns
 * `{ url, bunkerPubkey, userPubkey, uri(secret?), state, close() }`. `state` records
 * what the bunker saw: `requests` ({client, method, params}), `connects` ({client, secret, perms, metadata}).
 * Options: mode, userSk (the key it signs with), requiredSecret (connect must carry it).
 */
export async function startFakeBunker({ mode = 'ok', userSk = generateSecretKey(), requiredSecret = null } = {}) {
	const bunkerSk = generateSecretKey();
	const bunkerPubkey = getPublicKey(bunkerSk);
	const userPubkey = getPublicKey(userSk);
	const state = { mode, requests: [], connects: [], bound: new Set(), busyServed: false, sockets: 0 };
	const clients = new Set();
	const sockets = new Set();

	const broadcast = (ev) => {
		for (const c of clients) for (const [subId, filters] of c.subs) if (filters.some((f) => matches(f, ev))) c.send(JSON.stringify(['EVENT', subId, ev]));
	};

	const reply = (clientPubkey, id, body) => {
		const key = nip44.utils.getConversationKey(bunkerSk, clientPubkey);
		const ev = finalizeEvent(
			{ kind: NIP46_KIND, created_at: Math.floor(Date.now() / 1000), tags: [['p', clientPubkey]], content: nip44.encrypt(JSON.stringify({ id, ...body }), key) },
			bunkerSk
		);
		broadcast(ev);
	};

	const handleRequest = (ev) => {
		if (state.mode === 'silent') return;
		let req;
		try {
			req = JSON.parse(nip44.decrypt(ev.content, nip44.utils.getConversationKey(bunkerSk, ev.pubkey)));
		} catch {
			return; // not NIP-44 to us: like Heartwood, no reply at all
		}
		const client = ev.pubkey;
		state.requests.push({ client, method: req.method, params: req.params });
		const ok = (result) => reply(client, req.id, { result });
		const err = (error) => reply(client, req.id, { error });
		switch (req.method) {
			case 'ping':
				return ok('pong');
			case 'connect': {
				const [, secret, perms, metadata] = req.params;
				state.connects.push({ client, secret, perms, metadata });
				if (requiredSecret !== null && secret !== requiredSecret) return err('unauthorised');
				state.bound.add(client);
				return ok(secret || 'ack');
			}
			case 'get_public_key':
				return ok(userPubkey);
			case 'sign_event': {
				if (!state.bound.has(client)) return err('unauthorised');
				const t = JSON.parse(req.params[0]);
				if (state.mode === 'silent-sign') return;
				if (state.mode === 'refuse') return err('user denied');
				if (state.mode === 'device-timeout') return err('timeout');
				if (state.mode === 'busy-once' && !state.busyServed) {
					state.busyServed = true;
					return err('signer is busy with another approval; retry shortly');
				}
				const signed = finalizeEvent(state.mode === 'altered' ? { ...t, content: t.content + ' (changed)' } : t, userSk);
				const out = { ...signed };
				if (state.mode === 'bad-sig') out.sig = (out.sig[0] === 'a' ? 'b' : 'a') + out.sig.slice(1);
				return ok(JSON.stringify(out));
			}
			default:
				return err('unknown method');
		}
	};

	const server = createServer();
	server.on('upgrade', (req, socket) => {
		const key = req.headers['sec-websocket-key'];
		const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
		socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
		state.sockets++;
		sockets.add(socket);
		socket.on('close', () => sockets.delete(socket));
		const c = { subs: new Map(), send: (t) => socket.writable && socket.write(encodeFrame(t)) };
		clients.add(c);
		let buf = Buffer.alloc(0);
		socket.on('data', (chunk) => {
			const { frames, rest } = decodeFrames(Buffer.concat([buf, chunk]));
			buf = Buffer.from(rest);
			for (const { op, data } of frames) {
				if (op === 8) return socket.end();
				if (op === 9) {
					socket.write(Buffer.concat([Buffer.from([0x8a, data.length]), data]));
					continue;
				}
				if (op !== 1) continue;
				let msg;
				try {
					msg = JSON.parse(data.toString('utf8'));
				} catch {
					continue;
				}
				if (msg[0] === 'REQ') {
					c.subs.set(msg[1], msg.slice(2));
					c.send(JSON.stringify(['EOSE', msg[1]]));
				} else if (msg[0] === 'CLOSE') {
					c.subs.delete(msg[1]);
				} else if (msg[0] === 'EVENT') {
					const ev = msg[1];
					const valid = verifyEvent(ev);
					c.send(JSON.stringify(['OK', ev.id, valid, valid ? '' : 'invalid: bad signature']));
					if (!valid) continue;
					broadcast(ev);
					if (ev.kind === NIP46_KIND && ev.tags.some((t) => t[0] === 'p' && t[1] === bunkerPubkey)) setImmediate(() => handleRequest(ev));
				}
			}
		});
		const drop = () => clients.delete(c);
		socket.on('close', drop);
		socket.on('error', drop);
	});
	await new Promise((r) => server.listen(0, '127.0.0.1', r));
	const url = `ws://127.0.0.1:${server.address().port}`;
	return {
		url,
		bunkerPubkey,
		userPubkey,
		state,
		uri: (secret) => `bunker://${bunkerPubkey}?relay=${encodeURIComponent(url)}${secret ? `&secret=${encodeURIComponent(secret)}` : ''}`,
		close: () =>
			new Promise((r) => {
				for (const s of sockets) s.destroy();
				server.close(() => r());
			})
	};
}
