const swig = require("swig");
const nunjucks = require("nunjucks");

swig.setDefaults({ autoescape: false }); // vulnerable
const s2 = new swig.Swig({ autoescape: false }); // vulnerable
nunjucks.configure("views", { autoescape: false }); // vulnerable
swig.setDefaults({ autoescape: true }); // safe
swig.setDefaults({ cache: false }); // safe
nunjucks.configure("views", { autoescape: true }); // safe

// other name for the module, and options held in a variable
const tpl = require("swig-templates");
const opts = { autoescape: false };
tpl.setDefaults(opts); // vulnerable
