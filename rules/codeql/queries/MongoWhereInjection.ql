/**
 * @name MongoDB $where built from request data
 * @description A value from the request is placed into a `$where` clause,
 *              which MongoDB evaluates as JavaScript on the server.
 * @kind path-problem
 * @problem.severity error
 * @precision high
 * @security-severity 8.8
 * @id appsec-js/mongo-where-injection
 * @tags security
 *       external/cwe/cwe-943
 *       external/cwe/cwe-94
 */

import javascript

/** The value assigned to a `$where` property, in an object literal or by assignment. */
class WhereValue extends DataFlow::Node {
  WhereValue() { exists(DataFlow::PropWrite w | w.getPropertyName() = "$where" and this = w.getRhs()) }
}

module WhereConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof ActiveThreatModelSource }

  predicate isSink(DataFlow::Node n) { n instanceof WhereValue }

  // numeric conversion makes the value inert inside a JavaScript expression
  predicate isBarrier(DataFlow::Node n) {
    n = DataFlow::globalVarRef(["parseInt", "parseFloat", "Number"]).getACall()
  }
}

module WhereFlow = TaintTracking::Global<WhereConfig>;

import WhereFlow::PathGraph

from WhereFlow::PathNode source, WhereFlow::PathNode sink
where WhereFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "This $where clause is evaluated as JavaScript and depends on a $@.", source.getNode(),
  "user-provided value"
