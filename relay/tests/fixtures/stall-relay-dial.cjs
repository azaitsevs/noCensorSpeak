'use strict';

const { PassThrough } = require('node:stream');
const requireOverlay = require('../overlay-require.cjs');
const HyperDHT = requireOverlay('hyperdht');
const connect = HyperDHT.prototype.connect;

HyperDHT.prototype.connect = function (publicKey, options) {
  if (options?.relayThrough) {
    process.stderr.write('UDP_DIAL_STARTED\n');
    return new PassThrough();
  }
  return connect.call(this, publicKey, options);
};
