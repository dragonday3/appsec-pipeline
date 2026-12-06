const util = require("util");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");

module.exports = {
  // ruleid: appsec-js-hardcoded-credential
  cookieSecret: "session_cookie_secret_key_here",
  // ruleid: appsec-js-hardcoded-credential
  zapApiKey: "v9dn8bk2l3m4n5b6v7c8x9z0",
  // ruleid: appsec-js-hardcoded-credential
  dbPassword: "hunter2hunter2",
  // ruleid: appsec-js-hardcoded-credential
  stripeSecretKey: "sk_live_abcdef123456",
  // ok: appsec-js-hardcoded-credential
  dbSecret: process.env.DB_SECRET,
  // ok: appsec-js-hardcoded-credential
  port: "4000",
  // ok: appsec-js-hardcoded-credential
  password: "",
  // ok: appsec-js-hardcoded-credential
  forgotPassword: "Forgot your password?",
  // ok: appsec-js-hardcoded-credential
  resetTokenLabel: "Enter the reset token we emailed you",
  // ok: appsec-js-hardcoded-credential
  confirmPassword: "Confirm password"
};

// ruleid: appsec-js-hardcoded-credential
const adminPassword = "Admin_123";
// ok: appsec-js-hardcoded-credential
const label = "login form";

const seed = {
  // ruleid: appsec-js-hardcoded-credential
  password: "Admin_123"
};

function start(config, password, apiKey) {
  // ruleid: appsec-js-console-log-secret
  console.log(util.inspect(config, false, null));
  // ruleid: appsec-js-console-log-secret
  console.log("x", password);
  // ruleid: appsec-js-console-log-secret
  console.info(`token ${password}`);
  // ruleid: appsec-js-console-log-secret
  console.error("failed to call upstream", apiKey);
  // ok: appsec-js-console-log-secret
  console.log("Enter your password");
  // ok: appsec-js-console-log-secret
  console.log("password is", 5);
  // ok: appsec-js-console-log-secret
  console.log("server started");
  // ok: appsec-js-console-log-secret
  console.log("port", config.port);
}

function addUser(users, userName, password) {
  const user = {
    userName,
    password
  };
  // ruleid: appsec-js-plaintext-sensitive-storage
  users.insert(user);
}

function addUserDirect(users, req) {
  // ruleid: appsec-js-plaintext-sensitive-storage
  users.insertOne({ userName: req.body.u, password: req.body.p });
}

function addAccount(accounts, u, pw) {
  // ruleid: appsec-js-plaintext-sensitive-storage
  accounts.insertOne({ username: u, password: pw });
}

function addUserHashed(users, userName, password) {
  const user = {
    userName,
    password: bcrypt.hashSync(password, bcrypt.genSaltSync())
  };
  // ok: appsec-js-plaintext-sensitive-storage
  users.insert(user);
}

async function addUserHashVar(users, pw) {
  const h = await bcrypt.hash(pw, 10);
  // ok: appsec-js-plaintext-sensitive-storage
  users.insert({ password: h });
}

function addUserHashSyncVar(accounts, u, pw) {
  const digest = crypto.scryptSync(pw, "salt", 64);
  // ok: appsec-js-plaintext-sensitive-storage
  accounts.insertOne({ username: u, password: digest });
}

function addUserCallback(users, pw) {
  bcrypt.hash(pw, 10, (err, hashed) => {
    // ok: appsec-js-plaintext-sensitive-storage
    users.insertOne({ password: hashed });
  });
}

function addProfile(users, userName) {
  // ok: appsec-js-plaintext-sensitive-storage
  users.insertOne({ userName });
}
