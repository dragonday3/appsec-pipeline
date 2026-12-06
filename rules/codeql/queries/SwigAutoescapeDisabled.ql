/**
 * @name Template autoescaping disabled
 * @description Output escaping is turned off globally for a template engine
 *              (swig, nunjucks), so every variable is rendered as raw HTML.
 * @kind problem
 * @problem.severity error
 * @precision high
 * @security-severity 6.1
 * @id appsec-js/template-autoescape-disabled
 * @tags security
 *       external/cwe/cwe-79
 */

import javascript

from API::Node opts, string lib
where
  (
  lib = ["swig", "swig-templates"] and
  (
    opts = API::moduleImport(lib).getMember("setDefaults").getParameter(0) or
    opts = API::moduleImport(lib).getMember("Swig").getParameter(0) or
    opts = API::moduleImport(lib).getMember("init").getParameter(0)
  )
  or
  lib = "nunjucks" and
  (
    opts = API::moduleImport(lib).getMember("configure").getParameter([0, 1]) or
    opts = API::moduleImport(lib).getMember("Environment").getParameter(1)
  )
  ) and
  opts.getMember("autoescape").asSink().mayHaveBooleanValue(false)
select opts.asSink(), "Autoescaping is disabled for " + lib + "."
