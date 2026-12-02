/**
 * @name MCP tool selector reaches a protected effect without a principal-bound check
 * @description A caller-controlled object selector of an MCP tool flows to a returned
 *              value or a mutating store call. On that path, no check ties the selected
 *              object to the trusted principal before the effect.
 * @kind path-problem
 * @problem.severity error
 * @id nl-mcp-sta/mcp-bola-unbound-selector-spec
 * @tags security external/cwe/cwe-639 external/cwe/cwe-862
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import SpecFacts

// Spec-parameterized copy of rules/codeql/McpBolaUnboundSelector.ql (frozen).
// With the default SpecFacts.qll (entry decorator "tool", principal current_principal())
// it is equivalent to the frozen query. A per-repository SpecFacts.qll adds the facts the
// frozen query assumes: which calls, context variables, attribute paths and helper
// parameters carry the authenticated principal, and which decorators register
// client-callable handlers.

string entryDecoratorName(Function f) {
  result = f.getADecorator().(Call).getFunc().(Attribute).getName() and Spec::entryDecorator(result)
}

/** A client-callable handler: `@<server>.tool(...)`, plus any decorator named by the spec. */
class ToolFunction extends Function {
  ToolFunction() { exists(entryDecoratorName(this)) }

  predicate isTool() { entryDecoratorName(this) = "tool" }
}

/** Same selector heuristic as the Semgrep rule: id-, key-, scope- or filter-like parameters. */
bindingset[name]
predicate selectorName(string name) {
  name.regexpMatch("(?i)^(.*_)?(ids?|keys?|grant|token|handle|scope|filter|org|tenant|owner|user)(_.*)?$")
}

class SelectorSource extends DataFlow::ParameterNode {
  SelectorSource() {
    exists(ToolFunction f, Name arg |
      arg = f.getAnArg() and
      this.getParameter() = arg and
      (
        f.isTool() and selectorName(arg.getId())
        or
        // Non-tool handlers (resources, low-level API): every client-supplied argument.
        not f.isTool() and not arg.getId() = ["self", "cls", "ctx", "context", "server"]
      )
    )
  }
}

/** Resolve a call to a function defined in the database by name, following import aliases. */
string calleeName(Call c) {
  exists(string n | n = c.getFunc().(Name).getId() or n = c.getFunc().(Attribute).getName() |
    result = n
    or
    exists(Alias al |
      al.getAsname().(Name).getId() = n and result = al.getValue().(ImportMember).getName()
    )
  )
}

Function resolve(Call c) { result.getName() = calleeName(c) }

/** The function may raise, directly or through a function it calls. */
predicate mayRaise(Function f) {
  exists(Raise r | r.getScope() = f)
  or
  exists(Call c | c.getScope() = f and mayRaise(resolve(c)))
}

predicate principalCall(Call c) { Spec::principalCall(calleeName(c)) }

predicate pathSegment(string s) { exists(string p | Spec::principalPath(p) and s = p.splitAt(".")) }

/** Dotted suffixes of an attribute chain whose segments all occur in a spec path. */
string dottedSuffix(Expr e) {
  pathSegment(e.(Name).getId()) and result = e.(Name).getId()
  or
  exists(Attribute a | a = e and pathSegment(a.getName()) |
    result = a.getName() or result = dottedSuffix(a.getObject()) + "." + a.getName()
  )
}

/** An expression that, by the spec, yields the authenticated principal. */
predicate principalOrigin(Expr e) {
  principalCall(e)
  or
  // `<context var>.get()`
  exists(Attribute get | get = e.(Call).getFunc() and get.getName() = "get" |
    Spec::principalContextVar(get.getObject().(Name).getId()) or
    Spec::principalContextVar(get.getObject().(Attribute).getName())
  )
  or
  Spec::principalPath(dottedSuffix(e))
  or
  // A helper's parameter that receives the principal (never a handler argument).
  exists(Function f, Name prm |
    prm = f.getAnArg() and
    not f instanceof ToolFunction and
    Spec::principalParam(prm.getId()) and
    e.(Name).uses(prm.getVariable())
  )
  or
  principalOrigin(e.(Await).getValue())
}

/** An expression whose value is the trusted principal or derived from it. */
predicate isPrincipal(Expr e) {
  principalOrigin(e)
  or
  exists(Expr c |
    principalOrigin(c) and DataFlow::localFlow(DataFlow::exprNode(c), DataFlow::exprNode(e))
  )
  or
  // A variable assigned the principal, also when read from a nested scope such as
  // a comprehension (local flow does not cross scopes).
  exists(AssignStmt a, Name t |
    principalOrigin(a.getValue()) and
    a.getATarget() = t and
    e.(Name).uses(t.getVariable())
  )
  or
  isPrincipal(e.(Attribute).getObject())
  or
  isPrincipal(e.(Subscript).getObject())
}

predicate mentionsPrincipal(Expr e) { isPrincipal(e.getASubExpression*()) }

predicate mentionsVar(Expr e, Variable v) { e.getASubExpression*().(Name).uses(v) }

/** A use of variable `v`, as a data-flow node. */
predicate useOf(DataFlow::Node n, Variable v) { n.asExpr().(Name).uses(v) }

/** An `if` whose test binds `v` to the principal, and whose then-branch raises or runs a principal check. */
predicate raisingIfGuard(If ifs, Variable v) {
  mentionsPrincipal(ifs.getTest()) and
  mentionsVar(ifs.getTest(), v) and
  exists(AstNode inner | inner.getParentNode*() = ifs.getBody().getAnItem() |
    inner instanceof Raise
    or
    exists(Call c | c = inner and mentionsPrincipal(c.getAnArg()) and mayRaise(resolve(c)))
  )
}

/** A standalone call taking the principal and `v` whose callee may raise. */
predicate guardCall(Call c, Variable v) {
  exists(ExprStmt es | es.getValue() = c) and
  mentionsPrincipal(c.getAnArg()) and
  c.getAnArg().(Name).uses(v) and
  mayRaise(resolve(c))
}

/** An equality test against the principal, such as a comprehension filter. */
predicate positiveFilter(ConditionBlock cb, Variable v) {
  exists(Compare cmp |
    cb.getLastNode().getNode() = cmp and
    cmp.getOp(0) instanceof Eq and
    mentionsPrincipal(cmp) and
    mentionsVar(cmp, v)
  )
}

/** A use of an object after a check has bound it to the principal. */
predicate guardedUse(DataFlow::Node n) {
  exists(Variable v | useOf(n, v) |
    exists(If ifs |
      raisingIfGuard(ifs, v) and
      ifs.getTest().getAFlowNode().strictlyDominates(n.asCfgNode()) and
      not n.asExpr().getParentNode*() = ifs.getBody().getAnItem()
    )
    or
    exists(Call c | guardCall(c, v) and c.getAFlowNode().strictlyDominates(n.asCfgNode()))
    or
    exists(ConditionBlock cb | positiveFilter(cb, v) and cb.controls(n.asCfgNode().getBasicBlock(), true))
  )
}

/** A read lookup that is itself scoped by a principal field. */
predicate scopedLookup(DataFlow::Node n) {
  exists(Call c |
    n.asExpr() = c and
    c.getFunc()
        .(Attribute)
        .getName()
        .regexpMatch("(?i)^(get|find|list|search|filter|filter_by|query|select|fetch|load|read).*") and
    (mentionsPrincipal(c.getAnArg()) or mentionsPrincipal(c.getAKeyword().getValue()))
  )
}

/** The function enforces authorization itself, so its result is analyzed, not summarized. */
predicate containsGuard(Function f) {
  exists(If ifs, Variable v | ifs.getScope() = f and raisingIfGuard(ifs, v))
  or
  exists(Call c, Variable v | c.getScope() = f and guardCall(c, v))
}

class EffectSink extends DataFlow::Node {
  EffectSink() {
    exists(ToolFunction f, Return r | r.getScope() = f and this.asExpr() = r.getValue())
    or
    exists(Call c, ToolFunction f |
      c.getEnclosingModule() = f.getEnclosingModule() and
      c.getFunc()
          .(Attribute)
          .getName()
          .regexpMatch("(?i)^(delete|remove|update|cancel|create|insert|save|set|write|pop|purge).*") and
      (this.asExpr() = c.getAnArg() or this.asExpr() = c.getAKeyword().getValue())
    )
    or
    exists(Subscript outer, Subscript inner, ToolFunction f |
      outer.getCtx() instanceof Store and
      inner = outer.getObject() and
      inner.getEnclosingModule() = f.getEnclosingModule() and
      this.asExpr() = inner.getIndex()
    )
  }
}

module BolaConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof SelectorSource }

  predicate isSink(DataFlow::Node n) { n instanceof EffectSink }

  predicate isBarrier(DataFlow::Node n) { guardedUse(n) or scopedLookup(n) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    // A lookup keyed by a tainted value yields a tainted object.
    exists(Subscript s | a.asExpr() = s.getIndex() and b.asExpr() = s)
    or
    exists(Attribute at | a.asExpr() = at.getObject() and b.asExpr() = at)
    or
    // Calls are summarized as propagating, unless the callee enforces authorization
    // itself; those are analyzed through, so their internal checks apply.
    exists(Call c |
      b.asExpr() = c and
      (
        a.asExpr() = c.getAnArg() or
        a.asExpr() = c.getAKeyword().getValue() or
        a.asExpr() = c.getFunc().(Attribute).getObject()
      ) and
      not containsGuard(resolve(c))
    )
  }
}

module BolaFlow = TaintTracking::Global<BolaConfig>;

import BolaFlow::PathGraph

from BolaFlow::PathNode source, BolaFlow::PathNode sink
where BolaFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Caller-controlled selector $@ reaches a protected effect without a principal-bound check.",
  source.getNode(), source.getNode().toString()
