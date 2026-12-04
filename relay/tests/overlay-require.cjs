'use strict';

// Resolve dependencies from the same location as the relay client, including
// platform-specific packages installed inside overlay for a Linux test run.
module.exports = require('node:module').createRequire(require.resolve('../overlay/package.json'));
