const jwt = require('../index');
const { expect } = require('chai');
const { generateKeyPairSync, createPrivateKey, createSecretKey } = require('crypto');

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = rsa.privateKey.export({ type: 'pkcs1', format: 'pem' });
const payload = { foo: 'bar', iat: 1700000000 };

const signAsync = (key, opts, p) => new Promise((resolve, reject) => {
  jwt.sign(p || payload, key, opts, (err, token) => err ? reject(err) : resolve(token));
});

// Runs `check` on the first call and fails if the callback is invoked again before the next macrotask.
function once(done, check) {
  let calls = 0;
  return function () {
    if (++calls === 1) {
      try {
        check.apply(null, arguments);
      } catch (err) {
        return done(err);
      }
      setImmediate(function () {
        done(calls === 1 ? undefined : new Error('callback called ' + calls + ' times'));
      });
    }
  };
}

describe('async signing off the main thread', function () {
  ['RS256', 'RS384', 'RS512'].forEach(function (algorithm) {
    it(`${algorithm} callback output equals sync output for every key form`, function () {
      const encrypted = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pw' },
        publicKeyEncoding: { type: 'spki', format: 'pem' }
      });
      const keys = [
        pem,
        Buffer.from(pem),
        rsa.privateKey,
        createPrivateKey(pem),
        { key: encrypted.privateKey, passphrase: 'pw' }
      ];
      return Promise.all(keys.map(function (key) {
        return signAsync(key, { algorithm }).then(function (token) {
          expect(token).to.equal(jwt.sign(payload, key, { algorithm }));
        });
      }));
    });
  });

  it('honours options.encoding like the sync form', function () {
    const opts = { algorithm: 'RS256', encoding: 'binary' };
    return signAsync(pem, opts, 'caf\xe9').then(function (token) {
      expect(token).to.equal(jwt.sign('caf\xe9', pem, opts));
    });
  });

  ['PS256', 'PS384', 'PS512'].forEach(function (algorithm) {
    it(`${algorithm} callback output verifies`, function () {
      return signAsync(pem, { algorithm }).then(function (token) {
        expect(jwt.verify(token, rsa.publicKey, { algorithms: [algorithm] })).to.include({ foo: 'bar' });
      });
    });
  });

  [['ES256', 'prime256v1', 64], ['ES384', 'secp384r1', 96], ['ES512', 'secp521r1', 132]].forEach(function (c) {
    it(`${c[0]} callback output verifies and is ${c[2]} bytes`, function () {
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: c[1] });
      return signAsync(privateKey, { algorithm: c[0] }).then(function (token) {
        expect(Buffer.from(token.split('.')[2], 'base64').length).to.equal(c[2]);
        expect(jwt.verify(token, publicKey, { algorithms: [c[0]] })).to.include({ foo: 'bar' });
      });
    });
  });

  it('never calls back in the same tick', function (done) {
    let sync = true;
    jwt.sign(payload, pem, { algorithm: 'RS256' }, function (err) {
      expect(sync).to.equal(false);
      done(err);
    });
    sync = false;
  });

  it('blocks the event loop less than the sync form', function () {
    this.timeout(30000);
    const N = 100;
    // Longest gap between 1ms timer ticks while `run` is in flight.
    function maxGap(run) {
      let last = process.hrtime();
      let max = 0;
      const timer = setInterval(function () {
        const d = process.hrtime(last);
        max = Math.max(max, d[0] * 1e3 + d[1] / 1e6);
        last = process.hrtime();
      }, 1);
      return run().then(function () {
        const d = process.hrtime(last);
        max = Math.max(max, d[0] * 1e3 + d[1] / 1e6);
        clearInterval(timer);
        return max;
      });
    }
    const syncRun = () => new Promise(function (resolve) {
      setImmediate(function () {
        for (let i = 0; i < N; i++) jwt.sign(payload, pem, { algorithm: 'RS256' });
        resolve();
      });
    });
    const asyncRun = () => Promise.all(Array.from({ length: N }, () => signAsync(pem, { algorithm: 'RS256' })));
    return maxGap(syncRun).then(function (syncGap) {
      return maxGap(asyncRun).then(function (asyncGap) {
        expect(asyncGap).to.be.below(syncGap);
      });
    });
  });

  describe('errors from signCompact reach the callback exactly once', function () {
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
    const ed = generateKeyPairSync('ed25519').privateKey;
    const cases = {
      'crypto.sign rejecting the key asynchronously (EC key, PS256)': [ec, { algorithm: 'PS256' }],
      'crypto.sign rejecting the key asynchronously (ed25519 key, RS256)': [ed, { algorithm: 'RS256' }],
      'crypto.sign throwing synchronously (secret key, RS256)': [createSecretKey(Buffer.from('secret')), { algorithm: 'RS256' }],
      'an unserializable payload': [pem, { algorithm: 'RS256' }, { toJSON: function () { throw new Error('unserializable'); } }],
      'an unserializable payload with HS256': ['secret', { algorithm: 'HS256' }, { toJSON: function () { throw new Error('unserializable'); } }]
    };
    Object.keys(cases).forEach(function (name) {
      it(`for ${name}`, function (done) {
        const c = cases[name];
        jwt.sign(c[2] || payload, c[0], Object.assign({ allowInvalidAsymmetricKeyTypes: true }, c[1]), once(done, function (err) {
          expect(err).to.be.instanceof(Error);
        }));
      });
    });
  });

  describe('options.header.alg', function () {
    ['foo', 'hs256', 'HS1', 'RS1', 'ES1'].forEach(function (alg) {
      it(`rejects unsupported "${alg}" through the callback`, function (done) {
        jwt.sign(payload, alg.startsWith('HS') || alg === 'hs256' ? 'secret' : pem, { header: { alg }, allowInvalidAsymmetricKeyTypes: true }, function (err, token) {
          expect(err).to.be.instanceof(TypeError);
          expect(err.message).to.contain(`"${alg}" is not a valid algorithm.`);
          expect(token).to.equal(undefined);
          done();
        });
      });
    });

    it('still signs with a supported alg set only in the header', function () {
      return signAsync(pem, { header: { alg: 'RS256' } }).then(function (token) {
        expect(token).to.equal(jwt.sign(payload, pem, { header: { alg: 'RS256' } }));
      });
    });
  });

  // Matches jws, which swallowed callback errors; to be reconsidered in the next major.
  [['RS256', pem], ['HS256', 'secret'], ['none', undefined]].forEach(function (c) {
    it(`swallows an error thrown by the ${c[0]} callback instead of crashing`, function (done) {
      let calls = 0;
      jwt.sign(payload, c[1], { algorithm: c[0] }, function () {
        if (++calls === 1) setImmediate(() => done(calls === 1 ? undefined : new Error('called twice')));
        throw new Error('thrown by caller');
      });
    });
  });

  it('calls back once when two claims conflict with options', function (done) {
    jwt.sign({ iss: 'a', sub: 'b' }, pem, { algorithm: 'RS256', issuer: 'x', subject: 'y' }, once(done, function (err) {
      expect(err).to.be.instanceof(Error);
    }));
  });

  it('serializes an object payload at call time', function () {
    const p = { nested: { v: 1 } };
    const promise = signAsync(pem, { algorithm: 'RS256' }, p);
    p.nested.v = 2;
    return promise.then(function (token) {
      expect(jwt.decode(token).nested.v).to.equal(1);
    });
  });

  it('pads an ES* signature from a smaller curve like the sync form (P-256 with ES384)', function () {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const opts = { algorithm: 'ES384', allowInvalidAsymmetricKeyTypes: true };
    return signAsync(privateKey, opts).then(function (token) {
      expect(Buffer.from(token.split('.')[2], 'base64').length).to.equal(jwt.sign(payload, privateKey, opts).split('.')[2].length * 3 / 4);
      expect(jwt.verify(token, publicKey, { algorithms: ['ES384'], allowInvalidAsymmetricKeyTypes: true })).to.include({ foo: 'bar' });
    });
  });

  it('rejects an ES* algorithm whose curve is larger than the algorithm (P-521 with ES256)', function (done) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp521r1' });
    jwt.sign(payload, privateKey, { algorithm: 'ES256', allowInvalidAsymmetricKeyTypes: true }, once(done, function (err) {
      expect(err).to.be.instanceof(Error);
    }));
  });

  it('rejects an ES* algorithm with a small RSA key whose signature length matches', function (done) {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 512 });
    jwt.sign(payload, privateKey, { algorithm: 'ES256', allowInvalidAsymmetricKeyTypes: true, allowInsecureKeySizes: true }, once(done, function (err, token) {
      expect(err).to.be.instanceof(Error);
      expect(token).to.equal(undefined);
    }));
  });

  it('rejects an ES* algorithm with an RSA key instead of returning a malformed token', function (done) {
    jwt.sign(payload, pem, { algorithm: 'ES256', allowInvalidAsymmetricKeyTypes: true }, function (err, token) {
      expect(err).to.be.instanceof(Error);
      expect(token).to.equal(undefined);
      done();
    });
  });

  describe('key size', function () {
    const weak = generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey;

    it('rejects a 1024-bit key', function (done) {
      jwt.sign(payload, weak, { algorithm: 'RS256' }, function (err) {
        expect(err).to.be.instanceof(Error);
        done();
      });
    });

    it('accepts a 1024-bit key with allowInsecureKeySizes', function () {
      return signAsync(weak, { algorithm: 'RS256', allowInsecureKeySizes: true }).then(function (token) {
        expect(token).to.be.a('string');
      });
    });
  });

  it('signs HS* and none through the callback, matching sync', function () {
    const cases = [['HS256', 'secret'], ['HS384', 'secret'], ['HS512', 'secret'], ['none', undefined]];
    return Promise.all(cases.map(function (c) {
      return signAsync(c[1], { algorithm: c[0] }).then(function (token) {
        expect(token).to.equal(jwt.sign(payload, c[1], { algorithm: c[0] }));
      });
    }));
  });
});
