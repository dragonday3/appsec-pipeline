/**
 * @name Hard-coded session secret
 * @description The secret that signs the session cookie is a string constant
 *              in the source, so anyone with the code can forge session ids.
 * @kind problem
 * @problem.severity error
 * @precision medium
 * @security-severity 7.5
 * @id appsec-js/hardcoded-session-secret
 * @tags security
 *       external/cwe/cwe-798
 */

import javascript

module SecretConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n.asExpr().(StringLiteral).getValue().length() > 0
  }

  predicate isSink(DataFlow::Node n) {
    n =
      API::moduleImport(["express-session", "cookie-session"])
          .getParameter(0)
          .getMember("secret")
          .asSink()
    or
    n = API::moduleImport("cookie-parser").getParameter(0).asSink()
    or
    n = API::moduleImport("cookie-parser").getParameter(0).getArrayElement().asSink()
  }
}

module SecretFlow = DataFlow::Global<SecretConfig>;

from DataFlow::Node src, DataFlow::Node sink
where SecretFlow::flow(src, sink)
select sink, "The session secret is a $@.", src, "hard-coded string"
