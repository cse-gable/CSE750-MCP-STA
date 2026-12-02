/**
 * @name MCP tool/resource selector reaches a protected effect without a principal-bound check (v2)
 * @description Extended BOLA query using Models-as-Data (MaD) and an extensible PrincipalSource
 *              hierarchy, interprocedural principal tracking, resource/prompt entrypoints,
 *              boolean-returning guard helpers, and full interprocedural helper analysis.
 * @kind path-problem
 * @problem.severity error
 * @id nl-mcp-sta/mcp-bola-unbound-selector-v2
 * @tags security external/cwe/cwe-639 external/cwe/cwe-862
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
private import semmle.python.frameworks.data.ModelsAsData

/**
 * An MCP entrypoint handler: `@<server>.tool(...)`, `@<server>.read_resource(...)`,
 * `@<server>.resource(...)`, or `@<server>.get_prompt(...)`, excluding test files.
 */
class HandlerFunction extends Function {
  HandlerFunction() {
    this.getADecorator().(Call).getFunc().(Attribute).getName() in [
        "tool", "read_resource", "resource", "get_prompt"
      ] and
    not this.getLocation()
        .getFile()
        .getRelativePath()
        .regexpMatch("(?i)(^|/)tests?/.*|.*_test\\.py$|test_.*\\.py$")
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

Function resolve(Call c) {
  result.getName() = calleeName(c) and
  (
    result.getEnclosingModule() = c.getEnclosingModule()
    or
    exists(ImportMember im |
      im.getEnclosingModule() = c.getEnclosingModule() and
      im.getName() = result.getName() and
      im.getModule().(ImportExpr).getImportedModuleName().regexpMatch("(^|.*\\.)" + result.getEnclosingModule().getName() + "$")
    )
    or
    result.isMethod() and
    exists(ImportMember im |
      im.getEnclosingModule() = c.getEnclosingModule() and
      im.getModule().(ImportExpr).getImportedModuleName().regexpMatch("(^|.*\\.)" + result.getEnclosingModule().getName() + "$")
    )
  )
}

/**
 * Extensible base class for any DataFlow node introducing a trusted principal.
 * Combines MaD YAML models with structural SDK/framework heuristics.
 */
abstract class PrincipalSource extends DataFlow::Node { }

/** Sources contributed via Models-as-Data YAML (`extensions/mcp-principals.model.yml`). */
class MadPrincipalSource extends PrincipalSource {
  MadPrincipalSource() { ModelOutput::sourceNode(this, "mcp-principal") }
}

/** Known principal-accessor calls, including custom `get_user_id(ctx)` / `resolve_actor(ctx)` helpers. */
class CallNamePrincipalSource extends PrincipalSource {
  CallNamePrincipalSource() {
    exists(Call c |
      this.asExpr() = c and
      (
        calleeName(c) in [
            "current_principal", "get_access_token", "get_current_user", "current_user",
            "get_http_headers", "authenticated_member", "authenticated_user",
            "resolve_actor", "resolve_principal", "caller_identity", "active_actor"
          ]
        or
        calleeName(c).regexpMatch("(?i)^(get|current|active|authenticated|resolve)_(user(_id)?|actor|principal|member|tenant(_id)?|caller|session_user|auth_user)$") and
        forall(Expr arg | arg = c.getAnArg() or arg = c.getAKeyword().getValue() |
          arg.(Name).getId().regexpMatch("(?i)^(ctx|context|req|request|session)$")
        )
      )
    )
    or
    exists(Call c |
      this.asExpr() = c and
      c.getFunc().(Attribute).getName() = "decode" and
      c.getFunc().(Attribute).getObject().(Name).getId() = "jwt"
    )
  }
}

/** Callback parameter receiving a principal via a wrapper helper like `logged_call(actor, ..., body=_run)` or `body=lambda user: ...`. */
class WrapperCallbackPrincipalParam extends DataFlow::ParameterNode, PrincipalSource {
  WrapperCallbackPrincipalParam() {
    exists(Call wrapperCall, Function nested, Expr a |
      (a = wrapperCall.getAnArg() or a = wrapperCall.getAKeyword().getValue()) and
      a.(Name).getId().regexpMatch("(?i).*(actor|user|principal|session|member|token).*") and
      this.getParameter() = nested.getArg(0) and
      (
        exists(Name fnRef |
          (fnRef = wrapperCall.getAnArg() or fnRef = wrapperCall.getAKeyword().getValue()) and
          fnRef.getId() = nested.getName() and
          nested.getScope() = wrapperCall.getScope()
        )
        or
        exists(Lambda lam |
          (lam = wrapperCall.getAnArg() or lam = wrapperCall.getAKeyword().getValue()) and
          lam.getInnerScope() = nested
        )
      )
    )
  }
}

/** `ContextVar.get()` when the variable name indicates identity/session/auth context. */
class ContextVarPrincipalSource extends PrincipalSource {
  ContextVarPrincipalSource() {
    exists(Call c, Name recv |
      this.asExpr() = c and
      c.getFunc().(Attribute).getName() = "get" and
      c.getFunc().(Attribute).getObject() = recv and
      recv.getId().regexpMatch("(?i).*(user|principal|session|auth|tenant|actor|caller).*")
    )
  }
}

/** FastAPI-style dependency injection: `user = Depends(get_current_user)`. */
class FastApiDependsPrincipalSource extends DataFlow::ParameterNode, PrincipalSource {
  FastApiDependsPrincipalSource() {
    exists(HandlerFunction f, Parameter p, Call dep |
      p = f.getAnArg() and
      this.getParameter() = p and
      p.getDefault() = dep and
      dep.getFunc().(Name).getId() = "Depends" and
      dep.getAnArg().(Name).getId().regexpMatch("(?i).*(user|auth|principal|session|identity|token).*")
    )
  }
}

/** Context/Request attributes like `ctx.request_context`, `ctx.session`, `request.user`. */
class ContextAttrPrincipalSource extends PrincipalSource {
  ContextAttrPrincipalSource() {
    exists(Attribute a |
      this.asExpr() = a and
      (
        a.getName() in ["request_context", "session"] and
        a.getObject().(Name).getId().regexpMatch("(?i)^(ctx|context|req|request)$")
        or
        a.getName() = "user" and
        a.getObject().(Name).getId().regexpMatch("(?i)^(req|request)$")
      )
    )
  }
}

/** Stage 1: Global interprocedural tracking of trusted principals. */
module PrincipalConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof PrincipalSource }

  predicate isSink(DataFlow::Node n) { exists(n) }

  predicate isBarrier(DataFlow::Node n) {
    exists(BoolExpr be, SelectorSource ss, Name u |
      be.getOp() instanceof Or and
      n.asExpr() = be.getValues().getAnItem().getASubExpression*() and
      u = be.getValues().getAnItem().getASubExpression*() and
      u.uses(ss.getParameter().getVariable())
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    exists(Attribute at | a.asExpr() = at.getObject() and b.asExpr() = at)
    or
    exists(Subscript s | a.asExpr() = s.getObject() and b.asExpr() = s)
  }
}

module PrincipalFlow = DataFlow::Global<PrincipalConfig>;

/** An expression whose value is the trusted principal or derived from it. */
predicate isPrincipal(Expr e) {
  exists(PrincipalSource ps | ps.asExpr() = e)
  or
  PrincipalFlow::flowTo(DataFlow::exprNode(e))
  or
  // Comprehension / nested-scope fallback for local principal assignments.
  exists(AssignStmt a, Name t |
    PrincipalFlow::flowTo(DataFlow::exprNode(a.getValue())) and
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

predicate useOf(DataFlow::Node n, Variable v) { n.asExpr().(Name).uses(v) }

/** Same selector heuristic: id-, key-, scope- or filter-like parameters. */
bindingset[name]
predicate selectorName(string name) {
  name.regexpMatch("(?i)^(.*_)?(ids?|keys?|grant|token|handle|scope|filter|org|tenant|owner|user)(_.*)?$")
}

class SelectorSource extends DataFlow::ParameterNode {
  SelectorSource() {
    exists(HandlerFunction f, Name arg |
      arg = f.getAnArg() and
      this.getParameter() = arg and
      selectorName(arg.getId()) and
      not this instanceof PrincipalSource
    )
  }
}

/** The function may raise, directly or transitively. */
predicate mayRaise(Function f) {
  exists(Raise r | r.getScope() = f)
  or
  exists(Call c | c.getScope() = f and mayRaise(resolve(c)))
}

/**
 * Helper `f` compares a principal-derived value (either passed in or fetched inside `f`)
 * with an object-derived value and returns the boolean result.
 */
predicate boolBindingHelper(Function f) {
  exists(Return r |
    r.getScope() = f and
    mentionsPrincipal(r.getValue()) and
    exists(Compare cmp |
      cmp.getParentNode*() = r.getValue() and
      mentionsPrincipal(cmp)
    )
  )
}

/** An `if` whose test binds `v` to the principal, and whose body raises or calls a raising guard. */
predicate raisingIfGuard(If ifs, Variable v) {
  mentionsVar(ifs.getTest(), v) and
  (
    mentionsPrincipal(ifs.getTest())
    or
    exists(Call c |
      c = ifs.getTest().getASubExpression*() and
      boolBindingHelper(resolve(c)) and
      mentionsVar(c, v)
    )
  ) and
  exists(AstNode inner | inner.getParentNode*() = ifs.getBody().getAnItem() |
    inner instanceof Raise
    or
    exists(Call c | c = inner and mentionsPrincipal(c.getAnArg()) and mayRaise(resolve(c)))
  )
}

/** A standalone call taking a principal and `v` whose callee may raise. */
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

/** A variable `k` used as the lookup key to populate object variable `v` (e.g. `item = ITEMS[item_id]`). */
predicate keyForObject(Variable k, Variable v) {
  exists(AssignStmt a, Name target, Name keyUse |
    a.getATarget() = target and
    target.getVariable() = v and
    keyUse.uses(k) and
    keyUse.getScope() = a.getScope() and
    (
      a.getValue().(Subscript).getIndex() = keyUse
      or
      exists(Call getCall |
        a.getValue() = getCall and
        getCall.getFunc().(Attribute).getName().regexpMatch("(?i)^(get|find|fetch|load|read).*") and
        getCall.getAnArg() = keyUse
      )
    )
  )
}

/*
 * Passed-exit rule. A raising guard protects a use only if the use is reached through the
 * guard's *passed* exit. Dominance alone says the guard ran, not that it passed: when its
 * exception is swallowed (`with suppress(PermissionError)`, or an `except` clause that
 * falls through), the failed exit also continues to the use. CodeQL's Python CFG has no
 * exceptional edges for these constructs, so they are modelled on the AST.
 */

/** An exception type that would catch a failed authorization check. */
predicate catchesAuthFailure(Expr t) {
  exists(string n |
    (n = t.(Name).getId() or n = t.(Attribute).getName()) and
    n.regexpMatch("(?i)(Exception|BaseException|.*(permission|forbidden|unauthori[sz]ed|denied|access|auth).*)")
  )
  or
  catchesAuthFailure(t.(Tuple).getAnElt())
}

/** `with suppress(E)` (contextlib) where `E` covers an authorization failure. */
predicate suppressBlock(With w) {
  exists(Call s | s = w.getContextExpr() |
    (s.getFunc().(Name).getId() = "suppress" or s.getFunc().(Attribute).getName() = "suppress") and
    catchesAuthFailure(s.getAnArg())
  )
}

/** An `except` clause that catches an authorization failure and falls through (no raise or return). */
predicate swallowingHandler(ExceptStmt h) {
  (not exists(h.getType()) or catchesAuthFailure(h.getType())) and
  not exists(AstNode x | x.getParentNode*() = h.getBody().getAnItem() |
    x instanceof Raise or x instanceof Return
  )
}

predicate inBlock(AstNode n, StmtList body) { n.getParentNode*() = body.getAnItem() }

/**
 * The guard `g` can fail without stopping execution before `use`: its exception is swallowed
 * by a block that does not also contain `use` (nor, for `try`, an `else` that runs only on success).
 */
predicate failureReaches(AstNode g, AstNode use) {
  exists(With w | suppressBlock(w) and inBlock(g, w.getBody()) and not inBlock(use, w.getBody()))
  or
  exists(Try t, ExceptStmt h |
    h = t.getAHandler() and
    swallowingHandler(h) and
    inBlock(g, t.getBody()) and
    not inBlock(use, t.getBody()) and
    not inBlock(use, t.getOrelse())
  )
}

/** The guard can fail without its exception leaving the enclosing function. */
predicate failureSwallowed(AstNode g) {
  exists(With w | suppressBlock(w) and inBlock(g, w.getBody()))
  or
  exists(Try t, ExceptStmt h | h = t.getAHandler() and swallowingHandler(h) and inBlock(g, t.getBody()))
}

/** A use of an object (or its lookup key) after a check has bound it to the principal. */
predicate guardedUse(DataFlow::Node n) {
  exists(Variable v, Variable guardedVar |
    useOf(n, guardedVar) and
    (guardedVar = v or keyForObject(guardedVar, v))
  |
    exists(If ifs |
      raisingIfGuard(ifs, v) and
      ifs.getTest().getASubExpression*().getAFlowNode().strictlyDominates(n.asCfgNode()) and
      not n.asExpr().getParentNode*() = ifs.getBody().getAnItem() and
      not failureReaches(ifs, n.asExpr())
    )
    or
    exists(Call c |
      guardCall(c, v) and
      c.getAFlowNode().strictlyDominates(n.asCfgNode()) and
      not failureReaches(c, n.asExpr())
    )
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

/**
 * A function is safe to summarize as taint-propagating ONLY when it is external/unresolved,
 * or when it is a store-like lookup/search helper that does not contain any authorization guard,
 * scoped lookup, or comprehension filter.
 */
/** True if function `f` enforces authorization intrinsically (not merely via a caller-passed arg). */
predicate hasIntrinsicAuthz(Function f) {
  exists(If ifs, Variable v |
    ifs.getScope().getEnclosingScope*() = f and raisingIfGuard(ifs, v) and not failureSwallowed(ifs)
  )
  or
  exists(Call c, Variable v |
    c.getScope().getEnclosingScope*() = f and guardCall(c, v) and not failureSwallowed(c)
  )
  or
  exists(ConditionBlock cb, Variable v | cb.getScope().getEnclosingScope*() = f and positiveFilter(cb, v))
  or
  exists(DataFlow::Node n |
    n.asExpr().getScope().getEnclosingScope*() = f and
    scopedLookup(n) and
    // Principal originates inside `f` (not just a parameter that another caller might taint).
    exists(Call pc |
      pc.getScope().getEnclosingScope*() = f and
      any(PrincipalSource ps).asExpr() = pc
    )
  )
  or
  exists(Call c | c.getScope().getEnclosingScope*() = f and hasIntrinsicAuthz(resolve(c)))
}

/** True if call `c` to `f` is protected (either intrinsically inside `f`, or `f` does a scopedLookup and `c` passes a principal). */
predicate isGuardedCall(Call c, Function f) {
  f = resolve(c) and
  (
    hasIntrinsicAuthz(f)
    or
    (
      exists(DataFlow::Node n | n.asExpr().getScope().getEnclosingScope*() = f and scopedLookup(n)) and
      (mentionsPrincipal(c.getAnArg()) or mentionsPrincipal(c.getAKeyword().getValue()))
    )
    or
    exists(Call inner |
      inner.getScope().getEnclosingScope*() = f and
      isGuardedCall(inner, resolve(inner)) and
      (mentionsPrincipal(c.getAnArg()) or mentionsPrincipal(c.getAKeyword().getValue()))
    )
  )
}

class EffectSink extends DataFlow::Node {
  EffectSink() {
    exists(HandlerFunction f, Return r |
      r.getScope().getEnclosingScope*() = f and this.asExpr() = r.getValue()
    )
    or
    exists(Call c, HandlerFunction f, string mname |
      c.getEnclosingModule() = f.getEnclosingModule() and
      mname = c.getFunc().(Attribute).getName() and
      mname.regexpMatch("(?i)^(delete|remove|update|cancel|create|insert|save|set|write|pop|purge).*") and
      not mname in ["create_task", "set_result", "set_exception", "update_wrapper"] and
      not mname.regexpMatch("(?i).*_log(_.*)?$|^(write_log|log_.*)$") and
      not c.getFunc().(Attribute).getObject().(Name).getId() in [
          "asyncio", "logger", "logging", "log"
        ] and
      (this.asExpr() = c.getAnArg() or this.asExpr() = c.getAKeyword().getValue())
    )
    or
    exists(Subscript outer, Subscript inner, HandlerFunction f |
      outer.getCtx() instanceof Store and
      inner = outer.getObject() and
      inner.getEnclosingModule() = f.getEnclosingModule() and
      this.asExpr() = inner.getIndex()
    )
  }
}

/** True if argument `a` of call `c` binds to parameter `p` of `f` and `p` flows into a Return in `f` (or `**kwargs`). */
predicate argUsedInCallee(Call c, DataFlow::Node a, Function f) {
  f = resolve(c) and
  (
    exists(Parameter p, Name use, Return r |
      (
        exists(int i |
          a.asExpr() = c.getArg(i) and
          (
            f.isMethod() and p = f.getArg(i + 1)
            or
            not f.isMethod() and p = f.getArg(i)
          )
        )
        or
        exists(Keyword kw |
          kw = c.getAKeyword() and a.asExpr() = kw.getValue() and p = f.getArgByName(kw.getArg())
        )
        or
        a.asExpr() = c.getFunc().(Attribute).getObject() and f.isMethod() and p = f.getArg(0)
      ) and
      r.getScope() = f and
      use.uses(p.getVariable()) and
      use.getScope().getEnclosingScope*() = f and
      exists(AstNode anc | anc = use.getParentNode*() |
        anc = r.getValue()
        or
        anc.(Function).getScope().getEnclosingScope*() = f and
        exists(FunctionExpr fe | fe.getInnerScope() = anc and fe.getParentNode*() = r.getValue())
      )
    )
    or
    exists(Keyword kw |
      kw = c.getAKeyword() and a.asExpr() = kw.getValue() and exists(f.getKwarg())
    )
  )
}

module BolaConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof SelectorSource }

  predicate isSink(DataFlow::Node n) { n instanceof EffectSink }

  predicate isBarrier(DataFlow::Node n) {
    guardedUse(n) or scopedLookup(n) or n instanceof PrincipalSource
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    exists(Subscript s | a.asExpr() = s.getIndex() and b.asExpr() = s)
    or
    exists(Attribute at | a.asExpr() = at.getObject() and b.asExpr() = at)
    or
    // Closure capture: outer parameter/local referenced inside a nested helper function/lambda.
    exists(Variable v, Name use |
      a.asExpr().(Name).uses(v) and
      use.uses(v) and
      a.asExpr().getScope() = use.getScope().getEnclosingScope+() and
      b.asExpr() = use
    )
    or
    exists(Call c |
      b.asExpr() = c and
      (
        not exists(resolve(c)) and
        (
          a.asExpr() = c.getAnArg() or
          a.asExpr() = c.getAKeyword().getValue() or
          a.asExpr() = c.getFunc().(Attribute).getObject()
        )
        or
        exists(Function f |
          f = resolve(c) and
          f.getEnclosingModule() != c.getEnclosingModule() and
          not isGuardedCall(c, f) and
          argUsedInCallee(c, a, f)
        )
      )
    )
  }
}

module BolaFlow = TaintTracking::Global<BolaConfig>;

import BolaFlow::PathGraph

HandlerFunction sourceHandler(DataFlow::Node src) {
  exists(Name arg |
    arg = result.getAnArg() and
    src.(DataFlow::ParameterNode).getParameter() = arg
  )
}

HandlerFunction sinkHandler(DataFlow::Node snk) {
  exists(Return r |
    r.getScope().getEnclosingScope*() = result and
    snk.asExpr() = r.getValue()
  )
  or
  exists(Expr e |
    e = snk.asExpr() and
    e.getScope().getEnclosingScope*() = result
  )
}

from BolaFlow::PathNode source, BolaFlow::PathNode sink
where
  BolaFlow::flowPath(source, sink) and
  source.getNode().getLocation().getFile() = sink.getNode().getLocation().getFile() and
  (
    not exists(sinkHandler(sink.getNode()))
    or
    sinkHandler(sink.getNode()) = sourceHandler(source.getNode())
  )
select sink.getNode(), source, sink,
  "Caller-controlled selector $@ reaches a protected effect without a principal-bound check (v2).",
  source.getNode(), source.getNode().toString()
