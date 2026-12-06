/**
 * @name express-session cookie without secure or with httpOnly disabled
 * @description The `cookie` option of express-session omits `secure: true`
 *              or sets `httpOnly: false`, so the session cookie can travel over
 *              plain HTTP or be read by scripts.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @security-severity 5.0
 * @id appsec-js/session-cookie-flags
 * @tags security
 *       external/cwe/cwe-614
 *       external/cwe/cwe-1004
 */

import javascript

from API::CallNode call, API::Node opts, string msg
where
  call = API::moduleImport("express-session").getACall() and
  opts = call.getParameter(0) and
  (
    not exists(opts.getMember("cookie").getMember("secure")) and
    msg = "The session cookie does not set 'secure: true'."
    or
    opts.getMember("cookie").getMember("secure").asSink().mayHaveBooleanValue(false) and
    msg = "The session cookie sets 'secure: false'."
    or
    opts.getMember("cookie").getMember("httpOnly").asSink().mayHaveBooleanValue(false) and
    msg = "The session cookie sets 'httpOnly: false'."
  )
select call, msg
