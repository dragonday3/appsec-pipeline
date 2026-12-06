/**
 * @name Session fixation: session not regenerated at login
 * @description A route handler stores an identity in `req.session` without
 *              calling `req.session.regenerate`, so a session id known before
 *              login stays valid afterwards.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @security-severity 6.5
 * @id appsec-js/session-fixation-on-login
 * @tags security
 *       external/cwe/cwe-384
 */

import javascript

/**
 * A session field that holds an identity: `user`, `userId`, `uid`, `account`,
 * `login`, `auth`, `principal`, `admin`, with optional `is` prefix and `id` or
 * `name` suffix, or `loggedIn` / `authenticated`. The whole name must match, so
 * `userAgentSeen` or `loginAttempts` do not.
 */
bindingset[name]
predicate isIdentityField(string name) {
  name.toLowerCase()
      .regexpMatch("(is)?(user|uid|account|login|auth|principal|admin|logged_?in|authenticated)(_?id|_?name)?")
}

/**
 * Holds if a session `regenerate` call takes effect before `w`: `w` is inside
 * the callback given to `regenerate`, or the call precedes `w` in the same
 * function (the call can reach `w` in the control flow graph).
 */
predicate regeneratedBefore(DataFlow::PropWrite w) {
  exists(DataFlow::MethodCallNode c |
    c.getMethodName() = "regenerate" and
    c.getReceiver().(DataFlow::PropRef).getPropertyName() = "session"
  |
    w.getContainer().getEnclosingContainer*() = c.getAnArgument().getALocalSource().(DataFlow::FunctionNode).getFunction()
    or
    c.getContainer() = w.getContainer() and
    c.getAstNode().getFirstControlFlowNode().getASuccessor+() = w.getAstNode().getFirstControlFlowNode()
  )
}

from Express::RouteHandler h, Function f, DataFlow::PropWrite w, string field
where
  f.getAParameter() = h.getRequestParameter().getParameter() and
  w.getBase().(DataFlow::PropRead).getPropertyName() = "session" and
  h = w.getBase().(DataFlow::PropRead).getBase().(Http::RequestNode).getRouteHandler() and
  field = w.getPropertyName() and
  isIdentityField(field) and
  w.getContainer().getEnclosingContainer*() = f and
  not regeneratedBefore(w) and
  // a literal (flash flag, counter) does not establish identity
  not w.getRhs().asExpr() instanceof Literal
select w, "Session field '" + field + "' is set without regenerating the session id."
