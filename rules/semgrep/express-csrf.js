function unprotected(router, server, expressRouter) {
  // ruleid: appsec-js-express-post-route-no-csrf
  router.post("/profile", (req, res) => res.end());
  // ruleid: appsec-js-express-post-route-no-csrf
  server.put("/api/orders/:id", (req, res) => res.end());
  // ruleid: appsec-js-express-post-route-no-csrf
  expressRouter.delete("/cart/items", (req, res) => res.end());
  // ruleid: appsec-js-express-post-route-no-csrf
  router.patch("/settings", (req, res) => res.end());
  // ok: appsec-js-express-post-route-no-csrf
  router.get("/profile", (req, res) => res.end());
}

function viaCsurf(app) {
  const csrf = require("csurf");
  app.use(csrf());
  // ok: appsec-js-express-post-route-no-csrf
  app.post("/a", (req, res) => res.end());
}

function viaCsrfCsrf(server) {
  const { doubleCsrf } = require("csrf-csrf");
  // ok: appsec-js-express-post-route-no-csrf
  server.post("/b", (req, res) => res.end());
}

function viaLusca(app) {
  const lusca = require("lusca");
  app.use(lusca.csrf());
  // ok: appsec-js-express-post-route-no-csrf
  app.put("/c", (req, res) => res.end());
}

function viaCsrf(app) {
  const Tokens = require("csrf");
  // ok: appsec-js-express-post-route-no-csrf
  app.delete("/d", (req, res) => res.end());
}

function viaTinyCsrf(app) {
  const tiny = require("tiny-csrf");
  // ok: appsec-js-express-post-route-no-csrf
  app.post("/e", (req, res) => res.end());
}

function viaCsrfSync(apiRouter) {
  const sync = require("csrf-sync");
  // ok: appsec-js-express-post-route-no-csrf
  apiRouter.post("/f", (req, res) => res.end());
}

import csrfProtection from "csurf";
// ok: appsec-js-express-post-route-no-csrf
app.post("/g", (req, res) => res.end());
