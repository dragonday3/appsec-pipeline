/**
 * @name Server-side request forgery through needle or similar clients
 * @description A URL built from request data is passed to an outgoing HTTP
 *              client, including the `needle.get/post/...` method forms.
 * @kind path-problem
 * @problem.severity error
 * @precision high
 * @security-severity 7.5
 * @id appsec-js/needle-ssrf
 * @tags security
 *       external/cwe/cwe-918
 */

import javascript
import semmle.javascript.security.dataflow.RequestForgeryCustomizations

/** The URL argument of `needle.<verb>(url, ...)` and `needle.request(method, url, ...)`. */
class NeedleUrl extends DataFlow::Node {
  NeedleUrl() {
    exists(DataFlow::CallNode c, string m |
      c = API::moduleImport("needle").getMember(m).getACall()
    |
      m = ["get", "head", "delete", "post", "put", "patch"] and this = c.getArgument(0)
      or
      m = "request" and this = c.getArgument(1)
    )
  }
}

module SsrfConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof RequestForgery::Source }

  predicate isSink(DataFlow::Node n) { n instanceof RequestForgery::Sink or n instanceof NeedleUrl }

  predicate isBarrier(DataFlow::Node n) {
    n instanceof RequestForgery::Sanitizer or
    n = DataFlow::globalVarRef(["parseInt", "parseFloat", "Number"]).getACall()
  }
}

module SsrfFlow = TaintTracking::Global<SsrfConfig>;

import SsrfFlow::PathGraph

from SsrfFlow::PathNode source, SsrfFlow::PathNode sink
where SsrfFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "The URL of this request depends on a $@.", source.getNode(),
  "user-provided value"
