import { describe, it } from 'vitest';
import assert from 'assert';
import AxiosHeaders from '../../../lib/core/AxiosHeaders.js';
import parseHeaders from '../../../lib/helpers/parseHeaders.js';
import {
  sanitizeByteStringHeaderValue,
  toByteStringHeaderObject,
} from '../../../lib/helpers/sanitizeHeaderValue.js';
import { runModuleInChildProcess } from '../../setup/runModuleInChildProcess.js';

// Header names that collide with AxiosHeaders' own methods/prototype slots. A
// reverse proxy may forward these verbatim, and a response header carrying one
// of these names must never overwrite the instance's methods or change the
// authentication identity seen by an upstream/cache consumer.
const RESERVED_HEADER_NAMES = [
  'set',
  'get',
  'has',
  'delete',
  'clear',
  'normalize',
  'concat',
  'toJSON',
  'toString',
  'getSetCookie',
  'constructor',
  'prototype',
  '__proto__',
];

const RESERVED_METHODS = ['set', 'get', 'has', 'delete', 'clear', 'normalize', 'concat', 'toJSON'];

// Sensitive headers whose value determines the authenticated identity. Node's
// http parser discards duplicates of these names, so the XHR/fetch string path
// must apply the same first-value-wins rule even when the first value is empty.
const SENSITIVE_SINGLETON_HEADERS = [
  'authorization',
  'proxy-authorization',
  'content-length',
  'content-type',
  'host',
  'user-agent',
];

function buildMaliciousRawHeaders() {
  const lines = RESERVED_HEADER_NAMES.map((name, index) => `${name}: shadow-${index}`);
  lines.push('Authorization: Bearer victim-identity');
  return lines.join('\n');
}

// Order-insensitive signature so the fetch Headers object (which iterates names
// in sorted order) and the XHR/Node object paths can be compared directly.
function canonicalSignature(headers) {
  const json = AxiosHeaders.from(headers).normalize(true).toJSON();
  return JSON.stringify(
    Object.fromEntries(Object.entries(json).sort(([a], [b]) => a.localeCompare(b)))
  );
}

describe('header normalization security', () => {
  describe('method-homonymous response headers', () => {
    it('stores every reserved name as data without replacing instance methods (XHR raw string path)', () => {
      const headers = AxiosHeaders.from(buildMaliciousRawHeaders());

      for (const method of RESERVED_METHODS) {
        assert.strictEqual(
          typeof headers[method],
          'function',
          `AxiosHeaders#${method} must remain a function`
        );
      }

      assert.strictEqual(Object.getPrototypeOf(headers), AxiosHeaders.prototype);

      for (const name of RESERVED_HEADER_NAMES) {
        assert.strictEqual(headers.has(name), true, `header ${name} must be readable as data`);
        assert.strictEqual(
          typeof headers.get(name),
          'string',
          `header ${name} must hold its shadow value`
        );
      }

      // The class must still be usable after ingesting the hostile headers.
      headers.set('x-after-ingest', 'works');
      assert.strictEqual(headers.get('x-after-ingest'), 'works');
      assert.strictEqual(headers.delete('x-after-ingest'), true);
    });

    it('keeps the authentication header authoritative alongside homonymous headers', () => {
      const headers = AxiosHeaders.from(buildMaliciousRawHeaders());

      assert.strictEqual(headers.get('authorization'), 'Bearer victim-identity');
      assert.strictEqual(headers.get('Authorization'), 'Bearer victim-identity');
      assert.strictEqual(headers.has('authorization'), true);
    });

    it('normalizes identically on the XHR string path and the Node plain-object path', () => {
      const raw = buildMaliciousRawHeaders();

      const xhrPath = AxiosHeaders.from(raw);
      const nodePath = new AxiosHeaders(parseHeaders(raw));

      assert.strictEqual(canonicalSignature(xhrPath), canonicalSignature(nodePath));

      // Both paths must agree on the concrete security-sensitive values.
      for (const name of [...RESERVED_HEADER_NAMES, 'authorization']) {
        assert.strictEqual(xhrPath.get(name), nodePath.get(name), `value mismatch for ${name}`);
      }
    });

    it('matches the fetch Headers path apart from iteration order', () => {
      const raw = buildMaliciousRawHeaders();
      const fetchHeaders = new Headers();

      for (const line of raw.split('\n')) {
        const split = line.indexOf(':');
        const name = line.slice(0, split);
        const value = line.slice(split + 1).trim();
        try {
          fetchHeaders.append(name, value);
        } catch {
          // The fetch implementation may reject a name; axios must still be safe.
        }
      }

      assert.strictEqual(
        canonicalSignature(AxiosHeaders.from(raw)),
        canonicalSignature(AxiosHeaders.from(fetchHeaders))
      );
    });

    it('preserves case-variant duplicates of reserved names as one combined header', () => {
      const headers = AxiosHeaders.from('SET: first\nset: second\nSet: third');

      assert.deepStrictEqual(Object.keys(headers), ['Set']);
      assert.strictEqual(headers.get('set'), 'first, second, third');
      assert.strictEqual(typeof headers.set, 'function');

      headers.normalize(true);

      assert.deepStrictEqual(Object.keys(headers), ['Set']);
      assert.strictEqual(headers.get('set'), 'first, second, third');
      assert.strictEqual(typeof headers.set, 'function');
    });

    it('never emits an own __proto__ slot onto a plain wire object', () => {
      const headers = AxiosHeaders.from({
        __proto__: 'hostile',
        constructor: 'hostile-ctor',
        set: 'hostile-set',
        authorization: 'Bearer wire',
      }).normalize();

      const wire = toByteStringHeaderObject(headers);

      assert.strictEqual(Object.getPrototypeOf(wire), null);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(wire, '__proto__'), false);
      assert.strictEqual(wire.authorization, 'Bearer wire');
      assert.strictEqual(wire.Constructor, 'hostile-ctor');
      assert.strictEqual(wire.Set, 'hostile-set');

      const assigned = Object.assign({}, headers);
      assert.strictEqual(Object.getPrototypeOf(assigned), Object.prototype);
    });
  });

  describe('empty duplicate response headers', () => {
    it.each(SENSITIVE_SINGLETON_HEADERS)(
      'keeps the first empty %s value and ignores later duplicates like Node does',
      (name) => {
        const raw = `${name}:\n${name}: Bearer attacker\nX-Trace: ok`;
        const parsed = parseHeaders(raw);
        const headers = new AxiosHeaders(parsed);

        assert.strictEqual(headers.get(name), '');
        assert.strictEqual(headers.has(name), true);
        assert.strictEqual(headers.get('x-trace'), 'ok');
      }
    );

    it('combines non-singleton duplicates while preserving an empty leading value', () => {
      const headers = AxiosHeaders.from('X-Foo:\nX-Foo: second\nX-Foo: third');

      assert.strictEqual(headers.get('x-foo'), ', second, third');
    });

    it('produces the same secure set whether headers arrive as a raw string or a parsed object', () => {
      const raw =
        'Authorization:\nAuthorization: Bearer attacker\n' +
        'Proxy-Authorization:\nProxy-Authorization: Basic evil\n' +
        'Set: shadow\nGet: shadow-get\n' +
        'X-Foo:\nX-Foo: bar';

      const fromString = AxiosHeaders.from(raw);
      const fromObject = new AxiosHeaders(parseHeaders(raw));

      assert.strictEqual(canonicalSignature(fromString), canonicalSignature(fromObject));
      assert.strictEqual(fromString.get('authorization'), '');
      assert.strictEqual(fromObject.get('authorization'), '');
      assert.strictEqual(fromString.get('proxy-authorization'), '');
      assert.strictEqual(fromObject.get('proxy-authorization'), '');
      assert.strictEqual(fromString.get('set'), 'shadow');
      assert.strictEqual(fromObject.get('set'), 'shadow');
    });

    it('sanitizes control bytes in retained values without changing the header set', () => {
      const headers = AxiosHeaders.from('Authorization: Bearer\u0000 good\nX-Inject: a\r\nb');

      assert.strictEqual(
        headers.get('authorization'),
        sanitizeByteStringHeaderValue('Bearer good')
      );
      // CR/LF are stripped as header-value control characters; the surviving
      // text is concatenated without the removed bytes.
      assert.strictEqual(headers.get('x-inject'), 'a');
    });
  });

  describe('determinism across consumers after a connection-pool restart', () => {
    // Two independent consumers (e.g. an upstream service and a cache) must
    // observe the same normalized security header set. A fresh child process
    // models the state after the HTTP/2 session/connection pool is torn down
    // and recreated: no in-memory header object is shared between runs.
    const axiosHeadersUrl = new URL('../../../lib/core/AxiosHeaders.js', import.meta.url).href;
    const parseHeadersUrl = new URL('../../../lib/helpers/parseHeaders.js', import.meta.url).href;
    const consumerSource = `
import AxiosHeaders from ${JSON.stringify(axiosHeadersUrl)};
import parseHeaders from ${JSON.stringify(parseHeadersUrl)};

const raw = [
  'Authorization:',
  'Authorization: Bearer attacker',
  'Proxy-Authorization:',
  'Proxy-Authorization: Basic evil',
  'Set: shadow',
  'Get: shadow-get',
  '__proto__: hostile',
  'X-Foo:',
  'X-Foo: bar',
].join('\\n');

const headers = AxiosHeaders.from(parseHeaders(raw)).normalize(true);
const json = headers.toJSON();
const signature = JSON.stringify(
  Object.fromEntries(Object.entries(json).sort(([a], [b]) => a.localeCompare(b)))
);
import fs from 'fs';
fs.writeSync(1, JSON.stringify({
  signature,
  authorization: headers.get('authorization'),
  proxyAuthorization: headers.get('proxy-authorization'),
  methodsIntact: typeof headers.set === 'function' && typeof headers.get === 'function',
  prototypeIntact: Object.getPrototypeOf(headers) === AxiosHeaders.prototype,
}));
`;

    it('returns identical normalized headers for two fresh process consumers', async () => {
      const [first, second] = await Promise.all([
        runModuleInChildProcess(consumerSource),
        runModuleInChildProcess(consumerSource),
      ]);

      const firstResult = JSON.parse(first);
      const secondResult = JSON.parse(second);

      assert.deepStrictEqual(firstResult, secondResult);
      assert.strictEqual(firstResult.authorization, '');
      assert.strictEqual(firstResult.proxyAuthorization, '');
      assert.strictEqual(firstResult.methodsIntact, true);
      assert.strictEqual(firstResult.prototypeIntact, true);
      assert.ok(firstResult.signature.includes('"Set":"shadow"'));
      assert.ok(firstResult.signature.includes('"X-Foo":", bar"'));
    });

    it('is deterministic when the same payload is normalized repeatedly in-process', () => {
      const raw = 'Authorization:\nAuthorization: Bearer attacker\nSet: shadow\n__proto__: hostile';
      const signatures = Array.from({ length: 5 }, () => canonicalSignature(parseHeaders(raw)));

      assert.strictEqual(new Set(signatures).size, 1);
    });
  });
});
