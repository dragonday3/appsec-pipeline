const express = require("express");
const vm = require("vm");
const router = express.Router();

router.post("/calc", (req, res) => {
  // ruleid: appsec-js-code-injection-eval
  const a = eval(req.body.amount);
  const { expr } = req.query;
  // ruleid: appsec-js-code-injection-eval
  const f = new Function("return " + expr);
  // ruleid: appsec-js-code-injection-eval
  setTimeout(req.body.cmd, 10);
  // ruleid: appsec-js-code-injection-eval
  vm.runInNewContext(req.params.code);
  const input = req.body.value;
  // ruleid: appsec-js-code-injection-eval
  const g = Function(input);
  res.json({ a, f: f(), g });
});

server.post("/run", (request, reply) => {
  // ruleid: appsec-js-code-injection-eval
  const out = eval(request.body.script);
  // ruleid: appsec-js-code-injection-eval
  setInterval(request.query.job, 1000);
  reply.send(out);
});

router.post("/timers", (req, res) => {
  // ok: appsec-js-code-injection-eval
  setTimeout(() => res.end(), req.body.delay);
  // ok: appsec-js-code-injection-eval
  vm.runInNewContext("1 + 1", req.body.sandbox);
  // ok: appsec-js-code-injection-eval
  setImmediate(() => res.end(), req.query.n);
  res.end();
});

router.post("/safe", (req, res) => {
  // ok: appsec-js-code-injection-eval
  const a = parseInt(req.body.amount, 10);
  // ok: appsec-js-code-injection-eval
  const b = eval("1 + 2");
  // ok: appsec-js-code-injection-eval
  const c = JSON.parse(req.body.payload);
  // ok: appsec-js-code-injection-eval
  setTimeout(() => res.end(), 10);
  // ok: appsec-js-code-injection-eval
  const d = eval(Number(req.query.n));
  res.json({ a, b, c, d });
});
