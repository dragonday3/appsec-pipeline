const express = require("express");
const app = express();

app.get("/a", (req, res) => {
  const t = req.query.threshold;
  col.find({ $where: `this.stocks > '${t}'` }).toArray(() => {}); // vulnerable
});

app.post("/b", (req, res) => {
  const q = {};
  q.$where = "this.name == '" + req.body.name + "'"; // vulnerable
  col.find(q);
});

function build(v) {
  return { $where: "this.n > " + v }; // vulnerable through call
}
app.get("/c", (req, res) => col.find(build(req.query.n)));

app.get("/safe", (req, res) => {
  const n = parseInt(req.query.n, 10);
  col.find({ $where: "this.n > " + n }); // safe: numeric
  col.find({ n: { $gt: n } }); // safe: no $where
  col.find({ $where: "this.n > 5" }); // safe: constant
});

// other names for router, request and collection
const api = express.Router();
api.post("/search", (request, reply) => {
  const filter = { $where: "this.title.indexOf('" + request.body.q + "') >= 0" }; // vulnerable
  items.find(filter).toArray(() => reply.end());
});
