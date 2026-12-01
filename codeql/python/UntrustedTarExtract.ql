/**
 * @name Tar Slip from an untrusted archive (filterless extraction)
 * @description A tar archive whose name/fileobj is derived from remote or
 *              user-controlled input is extracted with extractall()/extract()
 *              and no `filter=` argument, allowing path traversal (Tar Slip).
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.1
 * @precision high
 * @id py/untrusted-tarfile-extract
 * @tags security
 *       external/cwe/cwe-022
 */

import python
import semmle.python.ApiGraphs
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import UntrustedTarFlow::PathGraph

/** The name/fileobj argument of a tarfile.open whose TarFile is extracted filterless. */
predicate filterlessOpenArg(DataFlow::Node arg) {
  exists(API::CallNode open, API::CallNode ext |
    open = API::moduleImport("tarfile").getMember("open").getACall() and
    (arg = [open.getArg(0), open.getArg(1)] or arg = open.getArgByName(["name", "fileobj"])) and
    ext = open.getReturn().getMember(["extractall", "extract"]).getACall() and
    not exists(ext.getArgByName("filter"))
  )
}

module UntrustedTarConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }
  predicate isSink(DataFlow::Node sink) { filterlessOpenArg(sink) }
}

module UntrustedTarFlow = TaintTracking::Global<UntrustedTarConfig>;

from UntrustedTarFlow::PathNode source, UntrustedTarFlow::PathNode sink
where UntrustedTarFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Untrusted archive from $@ is extracted without a 'filter=' argument (Tar Slip / CWE-022).",
  source.getNode(), "a remote/user-controlled source"
