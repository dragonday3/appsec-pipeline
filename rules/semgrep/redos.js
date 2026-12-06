// ruleid: appsec-js-redos-nested-quantifier
const a = /([0-9]+)+\#/;
// ruleid: appsec-js-redos-nested-quantifier
const b = /^(a+)+$/;
// ruleid: appsec-js-redos-nested-quantifier
const c = /^(\w+\s?)*$/;
// ruleid: appsec-js-redos-nested-quantifier
const d = /(.*)*x/;
// ruleid: appsec-js-redos-nested-quantifier
const e = new RegExp("^(a|b*)+$");

// ruleid: appsec-js-redos-nested-quantifier
const k = /^(\d+\.?)+$/;
// ruleid: appsec-js-redos-nested-quantifier
const l = /^(?:[a-z0-9]+-?)*$/;

// ok: appsec-js-redos-nested-quantifier
const f = /^[0-9]+#$/;
// ok: appsec-js-redos-nested-quantifier
const g = /^(abc|def)+$/;
// ok: appsec-js-redos-nested-quantifier
const h = /^([a-z]{2})-([0-9]+)$/;
// ok: appsec-js-redos-nested-quantifier
const i = /^[^@\s]+@[^@\s.]+\.[^@\s]+$/;
// ok: appsec-js-redos-nested-quantifier
const j = /(?:ab)?c/;
