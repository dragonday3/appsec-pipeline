const express = require("express");
const session = require("express-session");
const app = express();

app.use(session({ secret: process.env.S })); // vulnerable: no cookie options
app.use(session({ secret: process.env.S, cookie: { httpOnly: true } })); // vulnerable: no secure
app.use(session({ secret: process.env.S, cookie: { secure: false } })); // vulnerable: secure false
app.use(session({ secret: process.env.S, cookie: { secure: true, httpOnly: false } })); // vulnerable: httpOnly false
app.use(session({ secret: process.env.S, cookie: { secure: true, httpOnly: true } })); // safe

// other names for the module and the app
const sess = require("express-session");
const server = express();
server.use(sess({ secret: process.env.S, cookie: { maxAge: 1000 } })); // vulnerable: no secure
