const timespan = require('./lib/timespan');
const PS_SUPPORTED = require('./lib/psSupported');
const validateAsymmetricKey = require('./lib/validateAsymmetricKey');
const jws = require('jws');
const includes = require('lodash.includes');
const isBoolean = require('lodash.isboolean');
const isInteger = require('lodash.isinteger');
const isNumber = require('lodash.isnumber');
const isPlainObject = require('lodash.isplainobject');
const isString = require('lodash.isstring');
const once = require('lodash.once');
const { KeyObject, createSecretKey, createPrivateKey, createHmac, sign: cryptoSign } = require('crypto');
const oneShotAlgs = require('./lib/oneShotAlgs');
const ASYNC_SIGN_SUPPORTED = require('./lib/asyncSignSupported');

const SUPPORTED_ALGS = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'HS256', 'HS384', 'HS512', 'none'];
if (PS_SUPPORTED) {
  SUPPORTED_ALGS.splice(3, 0, 'PS256', 'PS384', 'PS512');
}

const sign_options_schema = {
  expiresIn: { isValid: function(value) { return isInteger(value) || (isString(value) && value); }, message: '"expiresIn" should be a number of seconds or string representing a timespan' },
  notBefore: { isValid: function(value) { return isInteger(value) || (isString(value) && value); }, message: '"notBefore" should be a number of seconds or string representing a timespan' },
  audience: { isValid: function(value) { return isString(value) || Array.isArray(value); }, message: '"audience" must be a string or array' },
  algorithm: { isValid: includes.bind(null, SUPPORTED_ALGS), message: '"algorithm" must be a valid string enum value' },
  header: { isValid: isPlainObject, message: '"header" must be an object' },
  encoding: { isValid: isString, message: '"encoding" must be a string' },
  issuer: { isValid: isString, message: '"issuer" must be a string' },
  subject: { isValid: isString, message: '"subject" must be a string' },
  jwtid: { isValid: isString, message: '"jwtid" must be a string' },
  noTimestamp: { isValid: isBoolean, message: '"noTimestamp" must be a boolean' },
  keyid: { isValid: isString, message: '"keyid" must be a string' },
  mutatePayload: { isValid: isBoolean, message: '"mutatePayload" must be a boolean' },
  allowInsecureKeySizes: { isValid: isBoolean, message: '"allowInsecureKeySizes" must be a boolean'},
  allowInvalidAsymmetricKeyTypes: { isValid: isBoolean, message: '"allowInvalidAsymmetricKeyTypes" must be a boolean'}
};

const registered_claims_schema = {
  iat: { isValid: isNumber, message: '"iat" should be a number of seconds' },
  exp: { isValid: isNumber, message: '"exp" should be a number of seconds' },
  nbf: { isValid: isNumber, message: '"nbf" should be a number of seconds' }
};

function validate(schema, allowUnknown, object, parameterName) {
  if (!isPlainObject(object)) {
    throw new Error('Expected "' + parameterName + '" to be a plain object.');
  }
  Object.keys(object)
    .forEach(function(key) {
      const validator = schema[key];
      if (!validator) {
        if (!allowUnknown) {
          throw new Error('"' + key + '" is not allowed in "' + parameterName + '"');
        }
        return;
      }
      if (!validator.isValid(object[key])) {
        throw new Error(validator.message);
      }
    });
}

function validateOptions(options) {
  return validate(sign_options_schema, false, options, 'options');
}

function validatePayload(payload) {
  return validate(registered_claims_schema, true, payload, 'payload');
}

const options_to_payload = {
  'audience': 'aud',
  'issuer': 'iss',
  'subject': 'sub',
  'jwtid': 'jti'
};

const options_for_objects = [
  'expiresIn',
  'notBefore',
  'noTimestamp',
  'audience',
  'issuer',
  'subject',
  'jwtid',
];

const ES_SIGNATURE_BYTES = { ES256: 64, ES384: 96, ES512: 132 };

const HMAC_DIGESTS = { HS256: 'sha256', HS384: 'sha384', HS512: 'sha512' };
const SIGNING_KEY_TYPES = ['rsa', 'rsa-pss', 'ec', 'dsa'];

function toJwsString(obj) {
  if (typeof obj === 'string') return obj;
  if (typeof obj === 'number' || Buffer.isBuffer(obj)) return obj.toString();
  return JSON.stringify(obj);
}

/**
 * Builds the JWS compact serialization exactly as jws does and signs it without jws, so the
 * RS/PS/ES private-key operation can run off the main thread. Where `crypto.sign` has no callback
 * form (Node < 15.12) it signs synchronously through jws and calls back on a later tick.
 * Never throws; `cb` is always called on a later tick.
 * @param {object} header
 * @param {*} payload
 * @param {KeyObject} key
 * @param {string} encoding payload encoding
 * @param {function(Error|null, string=)} cb
 */
function signCompact(header, payload, key, encoding, cb) {
  const alg = header.alg;
  if (!oneShotAlgs[alg] && !HMAC_DIGESTS[alg] && alg !== 'none') {
    // jws.sign rejects an unknown alg first, so this yields the same TypeError as before.
    try {
      jws.sign({ header: header, payload: payload, secret: key, encoding: encoding });
    } catch (err) {
      return process.nextTick(cb, err);
    }
    /* istanbul ignore next */
    return process.nextTick(cb, new TypeError('"' + alg + '" is not a valid algorithm.'));
  }

  /* istanbul ignore next: only reachable on Node < 15.12 */
  if (!ASYNC_SIGN_SUPPORTED) {
    try {
      return process.nextTick(cb, null, jws.sign({ header: header, payload: payload, secret: key, encoding: encoding }));
    } catch (err) {
      return process.nextTick(cb, err);
    }
  }

  let input;
  try {
    input = Buffer.from(toJwsString(header), 'binary').toString('base64url') + '.' + Buffer.from(toJwsString(payload), encoding).toString('base64url');
    if (alg === 'none' || HMAC_DIGESTS[alg]) {
      const mac = alg === 'none' ? '' : createHmac(HMAC_DIGESTS[alg], key).update(input).digest('base64url');
      return process.nextTick(cb, null, input + '.' + mac);
    }
    // Node 16/18 abort the process (V8 fatal error) when async crypto.sign gets a key that can't sign with a digest, e.g. ed25519.
    if (!SIGNING_KEY_TYPES.includes(key.asymmetricKeyType)) {
      return process.nextTick(cb, new Error('Unknown key type "' + key.asymmetricKeyType + '".'));
    }
    const { digest, options } = oneShotAlgs[alg];
    if (alg.startsWith('ES') && key.asymmetricKeyType !== 'ec') {
      return process.nextTick(cb, new Error('"' + alg + '" requires an EC key.'));
    }
    cryptoSign(digest, Buffer.from(input), Object.assign({ key: key }, options), function (err, signature) {
      if (err) return cb(err);
      if (alg.startsWith('ES')) {
        // Left-pad r and s to the width of `alg`, as jws's DER to JOSE conversion does for a smaller curve.
        const size = ES_SIGNATURE_BYTES[alg] / 2;
        const half = signature.length / 2;
        if (half > size) return cb(new Error('"' + alg + '" is too small for the curve of the key.'));
        const pad = Buffer.alloc(size - half);
        signature = Buffer.concat([pad, signature.slice(0, half), pad, signature.slice(half)]);
      }
      cb(null, input + '.' + signature.toString('base64url'));
    });
  } catch (err) {
    process.nextTick(cb, err);
  }
}

module.exports = function (payload, secretOrPrivateKey, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  } else {
    options = options || {};
  }

  const isObjectPayload = typeof payload === 'object' &&
                        !Buffer.isBuffer(payload);

  const header = Object.assign({
    alg: options.algorithm || 'HS256',
    typ: isObjectPayload ? 'JWT' : undefined,
    kid: options.keyid
  }, options.header);

  function failure(err) {
    if (callback) {
      return callback(err);
    }
    throw err;
  }

  if (!secretOrPrivateKey && options.algorithm !== 'none') {
    return failure(new Error('secretOrPrivateKey must have a value'));
  }

  if (secretOrPrivateKey != null && !(secretOrPrivateKey instanceof KeyObject)) {
    try {
      secretOrPrivateKey = createPrivateKey(secretOrPrivateKey)
    } catch (_) {
      try {
        secretOrPrivateKey = createSecretKey(typeof secretOrPrivateKey === 'string' ? Buffer.from(secretOrPrivateKey) : secretOrPrivateKey)
      } catch (_) {
        return failure(new Error('secretOrPrivateKey is not valid key material'));
      }
    }
  }

  if (header.alg.startsWith('HS') && secretOrPrivateKey.type !== 'secret') {
    return failure(new Error((`secretOrPrivateKey must be a symmetric key when using ${header.alg}`)))
  } else if (/^(?:RS|PS|ES)/.test(header.alg)) {
    if (secretOrPrivateKey.type !== 'private') {
      return failure(new Error((`secretOrPrivateKey must be an asymmetric key when using ${header.alg}`)))
    }
    if (!options.allowInsecureKeySizes &&
      !header.alg.startsWith('ES') &&
      secretOrPrivateKey.asymmetricKeyDetails !== undefined && //KeyObject.asymmetricKeyDetails is supported in Node 15+
      secretOrPrivateKey.asymmetricKeyDetails.modulusLength < 2048) {
      return failure(new Error(`secretOrPrivateKey has a minimum key size of 2048 bits for ${header.alg}`));
    }
  }

  if (typeof payload === 'undefined') {
    return failure(new Error('payload is required'));
  } else if (isObjectPayload) {
    try {
      validatePayload(payload);
    }
    catch (error) {
      return failure(error);
    }
    if (!options.mutatePayload) {
      payload = Object.assign({},payload);
    }
  } else {
    const invalid_options = options_for_objects.filter(function (opt) {
      return typeof options[opt] !== 'undefined';
    });

    if (invalid_options.length > 0) {
      return failure(new Error('invalid ' + invalid_options.join(',') + ' option for ' + (typeof payload ) + ' payload'));
    }
  }

  if (typeof payload.exp !== 'undefined' && typeof options.expiresIn !== 'undefined') {
    return failure(new Error('Bad "options.expiresIn" option the payload already has an "exp" property.'));
  }

  if (typeof payload.nbf !== 'undefined' && typeof options.notBefore !== 'undefined') {
    return failure(new Error('Bad "options.notBefore" option the payload already has an "nbf" property.'));
  }

  try {
    validateOptions(options);
  }
  catch (error) {
    return failure(error);
  }

  if (!options.allowInvalidAsymmetricKeyTypes) {
    try {
      validateAsymmetricKey(header.alg, secretOrPrivateKey);
    } catch (error) {
      return failure(error);
    }
  }

  const timestamp = payload.iat || Math.floor(Date.now() / 1000);

  if (options.noTimestamp) {
    delete payload.iat;
  } else if (isObjectPayload) {
    payload.iat = timestamp;
  }

  if (typeof options.notBefore !== 'undefined') {
    try {
      payload.nbf = timespan(options.notBefore, timestamp);
    }
    catch (err) {
      return failure(err);
    }
    if (typeof payload.nbf === 'undefined') {
      return failure(new Error('"notBefore" should be a number of seconds or string representing a timespan eg: "1d", "20h", 60'));
    }
  }

  if (typeof options.expiresIn !== 'undefined' && typeof payload === 'object') {
    try {
      payload.exp = timespan(options.expiresIn, timestamp);
    }
    catch (err) {
      return failure(err);
    }
    if (typeof payload.exp === 'undefined') {
      return failure(new Error('"expiresIn" should be a number of seconds or string representing a timespan eg: "1d", "20h", 60'));
    }
  }

  for (const key of Object.keys(options_to_payload)) {
    const claim = options_to_payload[key];
    if (typeof options[key] !== 'undefined') {
      if (typeof payload[claim] !== 'undefined') {
        return failure(new Error('Bad "options.' + key + '" option. The payload already has an "' + claim + '" property.'));
      }
      payload[claim] = options[key];
    }
  }

  const encoding = options.encoding || 'utf8';

  if (typeof callback === 'function') {
    callback = callback && once(callback);

    // Only sign goes off-thread: verify is ~30x cheaper (~14 µs vs ~428 µs for RS256), so a threadpool hop costs about what it saves.
    // shortcut: errors thrown by the caller's callback are swallowed, as jws did; let them propagate in the next major.
    signCompact(header, payload, secretOrPrivateKey, encoding, function (err, token) {
      // master surfaced throws from the error callback (jws emitted 'error' outside its try/catch)
      if (err) return callback(err);
      try {
        // TODO: Remove in favor of the modulus length check before signing once node 15+ is the minimum supported version
        if (!options.allowInsecureKeySizes && (header.alg.startsWith('RS') || header.alg.startsWith('PS')) && token.slice(token.lastIndexOf('.') + 1).length < 256) {
          return callback(new Error(`secretOrPrivateKey has a minimum key size of 2048 bits for ${header.alg}`));
        }
        callback(null, token);
      } catch (_) {}
    });
  } else {
    // TODO: Drop jws and the ASYNC_SIGN_SUPPORTED fallback once Node 15.12+ is the minimum supported version; sign both forms via signCompact.
    let signature = jws.sign({header: header, payload: payload, secret: secretOrPrivateKey, encoding: encoding});
    // TODO: Remove in favor of the modulus length check before signing once node 15+ is the minimum supported version
    if(!options.allowInsecureKeySizes && /^(?:RS|PS)/.test(header.alg) && signature.length < 256) {
      throw new Error(`secretOrPrivateKey has a minimum key size of 2048 bits for ${header.alg}`)
    }
    return signature
  }
};
