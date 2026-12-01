/**
 * @name Tarfile extraction without a safe filter (PEP 706)
 * @description Calling TarFile.extractall()/extract() without a `filter=`
 *              argument extracts member paths verbatim. For an untrusted
 *              archive this is a path traversal (Tar Slip): a member named
 *              `../../etc/cron.d/x` is written outside the destination.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision high
 * @id py/unsafe-tarfile-extract-nofilter
 * @tags security
 *       external/cwe/cwe-022
 */

import python
import semmle.python.ApiGraphs

API::Node tarFileObject() {
  result = API::moduleImport("tarfile").getMember("open").getReturn()
  or
  result = API::moduleImport("tarfile").getMember("TarFile").getReturn()
  or
  result = API::moduleImport("tarfile").getMember("TarFile").getMember(["open", "gzopen", "bz2open", "xzopen"]).getReturn()
}

from API::CallNode call, string meth
where
  (meth = "extractall" or meth = "extract") and
  call = tarFileObject().getMember(meth).getACall() and
  not exists(call.getArgByName("filter"))
select call,
  "tarfile ." + meth + "() called without a 'filter=' argument (PEP 706): unsafe for untrusted archives (Tar Slip / CWE-022)."
