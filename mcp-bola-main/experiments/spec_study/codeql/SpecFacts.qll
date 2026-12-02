/** Default specification: equivalent to the frozen query's built-in assumptions. */
module Spec {
  predicate entryDecorator(string n) { n = "tool" }

  predicate principalCall(string n) { n = "current_principal" }

  predicate principalContextVar(string n) { none() }

  predicate principalPath(string p) { none() }

  predicate principalParam(string n) { none() }
}
