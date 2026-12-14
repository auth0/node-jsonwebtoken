const semver = require('semver');

// crypto.sign() accepts a callback from Node 15.12.
module.exports = semver.satisfies(process.version, '>=15.12.0');
