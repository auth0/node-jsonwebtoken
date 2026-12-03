const { constants } = require('crypto');

/**
 * Digest and `crypto.sign` options per algorithm. Derived from
 * https://github.com/auth0/node-jsonwebtoken/pull/978 (RS/PS/ES only).
 */
const oneShotAlgs = {};

[256, 384, 512].forEach(function (bits) {
  const digest = 'sha' + bits;
  oneShotAlgs['RS' + bits] = { digest: digest, options: {} };
  oneShotAlgs['PS' + bits] = {
    digest: digest,
    options: { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }
  };
  oneShotAlgs['ES' + bits] = { digest: digest, options: { dsaEncoding: 'ieee-p1363' } };
});

module.exports = oneShotAlgs;
