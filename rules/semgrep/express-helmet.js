const express = require("express");

// ruleid: appsec-js-express-no-helmet, appsec-js-express-x-powered-by-enabled
const app = express();

// ruleid: appsec-js-express-no-helmet
const withDisable = express();
setTimeout(() => {
  withDisable.disable("x-powered-by");
}, 0);

// ruleid: appsec-js-express-no-helmet
const withSet = express();
withSet.set("x-powered-by", false);

const helmet = require("helmet");

// ok: appsec-js-express-no-helmet, appsec-js-express-x-powered-by-enabled
const secured = express();
secured.use(helmet());

// helmet is loaded in this file but never applied to this app
// ruleid: appsec-js-express-no-helmet, appsec-js-express-x-powered-by-enabled
const unprotected = express();

const hm = require("helmet");
// ok: appsec-js-express-no-helmet, appsec-js-express-x-powered-by-enabled
const server = express();
server.use(hm.hidePoweredBy());

// helmet required after the app is created, still applied to it
// ok: appsec-js-express-no-helmet, appsec-js-express-x-powered-by-enabled
const lateApp = express();
const lateHelmet = require("helmet");
lateApp.use(lateHelmet());

// ok: appsec-js-express-no-helmet, appsec-js-express-x-powered-by-enabled
const inline = express();
inline.use(require("helmet")());

import esHelmet from "helmet";
// ok: appsec-js-express-no-helmet, appsec-js-express-x-powered-by-enabled
const esApp = express();
esApp.use(esHelmet());
