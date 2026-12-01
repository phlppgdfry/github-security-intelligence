/**
 * @name Zip Slip via manual archive extraction
 * @description A member name read from a zip archive is used to build a
 *              filesystem path that is opened or joined, without going through
 *              zipfile's own sanitizing extractall()/extract(). A crafted member
 *              name can escape the destination directory (Zip Slip, CWE-022).
 *              Note: zipfile.extractall()/extract() themselves strip '..' and
 *              absolute paths, so only hand-rolled extraction is unsafe.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id py/zip-slip-manual-extract
 * @tags security
 *       external/cwe/cwe-022
 */

import python
import semmle.python.ApiGraphs
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import ZipSlipFlow::PathGraph

/** A `zipfile.ZipFile(...)` / `zipfile.PyZipFile(...)` object. */
API::Node zipFileObject() {
  result = API::moduleImport("zipfile").getMember(["ZipFile", "PyZipFile"]).getReturn()
}

/** A list of member names/infos obtained from a zip archive. */
predicate zipMemberNameSource(DataFlow::Node n) {
  n = zipFileObject().getMember(["namelist", "infolist"]).getACall()
  or
  n = API::moduleImport("zipfile").getMember("ZipInfo").getReturn().getMember("filename").asSource()
}

/**
 * The path argument of an `open(...)` call — the write context that makes a
 * tainted path an actual Zip Slip. `os.path.join(...)` is deliberately NOT a
 * sink: it is only a path-building step (see `isAdditionalFlowStep`). Treating
 * the bare join as a sink produced false positives where the joined path flowed
 * into a non-write call such as `os.remove()` (e.g. a delete helper), which is
 * not a Zip Slip write.
 */
predicate writePathSink(DataFlow::Node n) { n = API::builtin("open").getACall().getArg(0) }

module ZipSlipConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { zipMemberNameSource(source) }

  predicate isSink(DataFlow::Node sink) { writePathSink(sink) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    // Taint flows through a `.filename` attribute read (e.g. `info.filename`).
    exists(AttrNode attr |
      attr.getObject() = a.asCfgNode() and
      attr.getName() = "filename" and
      b.asCfgNode() = attr
    )
    or
    // The member name is carried through `os.path.join(dest, name)` into the
    // path it builds, so a downstream `open(...)` on that path is reached.
    exists(API::CallNode join |
      join = API::moduleImport("os").getMember("path").getMember("join").getACall() and
      a = join.getArg(_) and
      b = join
    )
  }
}

module ZipSlipFlow = TaintTracking::Global<ZipSlipConfig>;

from ZipSlipFlow::PathNode source, ZipSlipFlow::PathNode sink
where ZipSlipFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Zip member name from $@ builds a filesystem path without containment validation (Zip Slip / CWE-022).",
  source.getNode(), "a zip archive"
