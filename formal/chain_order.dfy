// Model of the chain ordering in internal/cert/chain.go (orderCerts and
// leafIndex). See formal/README.md for what is proved and what is assumed.
//
// A certificate is abstracted to the five fields orderCerts reads:
//   subject, issuer  the Subject and Issuer DN strings, compared only for
//                    equality, so a natural number each is enough;
//   ski, aki         SubjectKeyId and AuthorityKeyId; None is an empty slice;
//   isCA             the basic-constraints CA flag.

datatype Option<T> = None | Some(v: T)

datatype Cert = Cert(subject: nat, issuer: nat, ski: Option<nat>, aki: Option<nat>, isCA: bool)

// ---------------------------------------------------------------------------
// The lookups. Go builds skiMap and subjectMap by assigning in index order,
// so a key held by several certificates maps to the last of them.

function LastSki(cs: seq<Cert>, k: nat): Option<nat>
  ensures var r := LastSki(cs, k); r.Some? ==> r.v < |cs| && cs[r.v].ski == Some(k)
  ensures var r := LastSki(cs, k); r.Some? ==> forall j :: r.v < j < |cs| ==> cs[j].ski != Some(k)
  ensures LastSki(cs, k).None? ==> forall j :: 0 <= j < |cs| ==> cs[j].ski != Some(k)
{
  if |cs| == 0 then None
  else if cs[|cs|-1].ski == Some(k) then Some(|cs|-1)
  else LastSki(cs[..|cs|-1], k)
}

function LastSubject(cs: seq<Cert>, s: nat): Option<nat>
  ensures var r := LastSubject(cs, s); r.Some? ==> r.v < |cs| && cs[r.v].subject == s
  ensures var r := LastSubject(cs, s); r.Some? ==> forall j :: r.v < j < |cs| ==> cs[j].subject != s
  ensures LastSubject(cs, s).None? ==> forall j :: 0 <= j < |cs| ==> cs[j].subject != s
{
  if |cs| == 0 then None
  else if cs[|cs|-1].subject == s then Some(|cs|-1)
  else LastSubject(cs[..|cs|-1], s)
}

// issuerOf: AKI -> SKI first, then Issuer DN -> Subject DN. An empty AKI
// never matches, because certificates without an SKI are not in skiMap.
opaque function IssuerOf(cs: seq<Cert>, c: Cert): Option<nat>
  ensures var r := IssuerOf(cs, c); r.Some? ==> r.v < |cs|
{
  if c.aki.Some? && LastSki(cs, c.aki.v).Some? then LastSki(cs, c.aki.v)
  else LastSubject(cs, c.issuer)
}

// ---------------------------------------------------------------------------
// Specification of the leaf.

predicate SelfSigned(c: Cert) { c.subject == c.issuer }

opaque ghost predicate IsIssuer(cs: seq<Cert>, j: nat) {
  exists i :: 0 <= i < |cs| && IssuerOf(cs, cs[i]) == Some(j)
}

// A certificate that issued nothing in the bundle and is not self-signed.
ghost predicate Unused(cs: seq<Cert>, i: nat) requires i < |cs| {
  !IsIssuer(cs, i) && !SelfSigned(cs[i])
}

ghost predicate UnusedEE(cs: seq<Cert>, i: nat) requires i < |cs| { Unused(cs, i) && !cs[i].isCA }
ghost predicate NonCA(cs: seq<Cert>, i: nat) requires i < |cs| { !cs[i].isCA }

// The leaf, by priority:
//   1. the first unused end-entity certificate;
//   2. otherwise the first unused certificate (an unused CA);
//   3. otherwise the first end-entity certificate;
//   4. otherwise the first certificate.
ghost predicate LeafSpec(cs: seq<Cert>, l: nat) {
  l < |cs| &&
  if exists i :: 0 <= i < |cs| && UnusedEE(cs, i) then
    UnusedEE(cs, l) && forall j :: 0 <= j < l ==> !UnusedEE(cs, j)
  else if exists i :: 0 <= i < |cs| && Unused(cs, i) then
    Unused(cs, l) && forall j :: 0 <= j < l ==> !Unused(cs, j)
  else if exists i :: 0 <= i < |cs| && NonCA(cs, i) then
    NonCA(cs, l) && forall j :: 0 <= j < l ==> !NonCA(cs, j)
  else
    l == 0
}

// LeafSpec names exactly one certificate, so the leaf is a function of the
// bundle: no tie-breaking is left to the implementation.
lemma LeafSpecUnique(cs: seq<Cert>, a: nat, b: nat)
  requires LeafSpec(cs, a) && LeafSpec(cs, b)
  ensures a == b
{
}

// ---------------------------------------------------------------------------
// Sequences of distinct indices.

ghost predicate Distinct(s: seq<nat>) {
  forall i, j :: 0 <= i < j < |s| ==> s[i] != s[j]
}

ghost predicate InRange(s: seq<nat>, n: nat) {
  forall i :: 0 <= i < |s| ==> s[i] < n
}

ghost predicate IsPermutation(s: seq<nat>, n: nat) {
  |s| == n && Distinct(s) && InRange(s, n) && forall j :: 0 <= j < n ==> j in s
}

lemma SubsetCard<T>(a: set<T>, b: set<T>)
  requires a <= b
  ensures |a| <= |b|
  decreases |b|
{
  if a != {} {
    var x :| x in a;
    SubsetCard(a - {x}, b - {x});
  }
}

// {0, ..., n-1}
ghost function Range(n: nat): set<nat> {
  if n == 0 then {} else Range(n - 1) + {n - 1}
}

lemma RangeCard(n: nat)
  ensures |Range(n)| == n
  ensures forall x: nat :: x in Range(n) <==> x < n
{
  if n > 0 {
    RangeCard(n - 1);
  }
}

function Elems(s: seq<nat>): set<nat> { set x | x in s }

lemma DistinctCard(s: seq<nat>)
  requires Distinct(s)
  ensures |Elems(s)| == |s|
{
  if |s| > 0 {
    DistinctCard(s[1..]);
    assert Elems(s) == {s[0]} + Elems(s[1..]);
    assert s[0] !in Elems(s[1..]);
  }
}

// Pigeonhole: n distinct indices below n cannot leave one out.
lemma DistinctBound(s: seq<nat>, n: nat, missing: nat)
  requires Distinct(s) && InRange(s, n) && missing < n && missing !in s
  ensures |s| < n
{
  DistinctCard(s);
  RangeCard(n);
  SubsetCard(Elems(s), Range(n) - {missing});
}

// A distinct sequence that covers 0..n-1 and stays below n has length n.
lemma CoverLength(s: seq<nat>, n: nat)
  requires Distinct(s) && InRange(s, n) && forall j :: 0 <= j < n ==> j in s
  ensures |s| == n
{
  DistinctCard(s);
  RangeCard(n);
  assert Elems(s) == Range(n);
}

// ---------------------------------------------------------------------------
// The implementation model, statement for statement with chain.go.

method ComputeIsIssuer(cs: seq<Cert>) returns (r: seq<bool>)
  ensures |r| == |cs|
  ensures forall j :: 0 <= j < |cs| ==> (r[j] <==> IsIssuer(cs, j))
{
  reveal IsIssuer();
  r := seq(|cs|, _ => false);
  var i := 0;
  while i < |cs|
    invariant 0 <= i <= |cs| && |r| == |cs|
    invariant forall j :: 0 <= j < |cs| ==>
      (r[j] <==> exists m :: 0 <= m < i && IssuerOf(cs, cs[m]) == Some(j))
  {
    var o := IssuerOf(cs, cs[i]);
    if o.Some? {
      r := r[o.v := true];
    }
    i := i + 1;
  }
}

method LeafIndex(cs: seq<Cert>, isIssuer: seq<bool>) returns (leaf: nat)
  requires |cs| > 0
  requires |isIssuer| == |cs| && forall j :: 0 <= j < |cs| ==> (isIssuer[j] <==> IsIssuer(cs, j))
  ensures LeafSpec(cs, leaf)
{
  var firstUnused, firstNonCA := -1, -1;
  var i := 0;
  while i < |cs|
    invariant 0 <= i <= |cs|
    invariant forall j :: 0 <= j < i ==> !UnusedEE(cs, j)
    invariant firstNonCA == -1 ==> forall j :: 0 <= j < i ==> !NonCA(cs, j)
    invariant firstNonCA != -1 ==> (0 <= firstNonCA < i && NonCA(cs, firstNonCA)
      && forall j :: 0 <= j < firstNonCA ==> !NonCA(cs, j))
    invariant firstUnused == -1 ==> forall j :: 0 <= j < i ==> !Unused(cs, j)
    invariant firstUnused != -1 ==> (0 <= firstUnused < i && Unused(cs, firstUnused)
      && forall j :: 0 <= j < firstUnused ==> !Unused(cs, j))
  {
    if firstNonCA == -1 && !cs[i].isCA {
      firstNonCA := i;
    }
    if isIssuer[i] || SelfSigned(cs[i]) {
      i := i + 1;
      continue;
    }
    if !cs[i].isCA {
      assert UnusedEE(cs, i);
      return i;
    }
    if firstUnused == -1 {
      firstUnused := i;
    }
    i := i + 1;
  }
  if firstUnused != -1 {
    return firstUnused;
  }
  if firstNonCA != -1 {
    return firstNonCA;
  }
  return 0;
}

// The walk from the leaf: each step goes to the issuer of the step before,
// and it stops at the first certificate with no issuer in the bundle or whose
// issuer is already in the walk (a self-signed root, or a cycle).
ghost predicate IssuerWalk(cs: seq<Cert>, s: seq<nat>)
  requires InRange(s, |cs|)
{
  forall i :: 0 <= i < |s| - 1 ==> IssuerOf(cs, cs[s[i]]) == Some(s[i+1])
}

method OrderCerts(cs: seq<Cert>) returns (ordered: seq<nat>, chainLen: nat)
  requires |cs| > 0
  // Every certificate appears exactly once: none dropped, none repeated.
  ensures IsPermutation(ordered, |cs|)
  // The output starts with the leaf as LeafSpec defines it.
  ensures LeafSpec(cs, ordered[0])
  // The first chainLen entries are the issuer walk from the leaf, and the
  // walk went as far as it could.
  ensures 1 <= chainLen <= |cs|
  ensures IssuerWalk(cs, ordered[..chainLen])
  ensures var nx := IssuerOf(cs, cs[ordered[chainLen-1]]);
            nx.None? || nx.v in ordered[..chainLen]
  // The rest are the certificates the walk missed, in input order.
  ensures forall i, j :: chainLen <= i < j < |cs| ==> ordered[i] < ordered[j]
  // So there is a broken-chain warning exactly when the walk missed some.
{
  var isIssuer := ComputeIsIssuer(cs);
  var leaf := LeafIndex(cs, isIssuer);

  ordered := [leaf];
  var visited := seq(|cs|, j => j == leaf);
  var current := leaf;
  while true
    invariant 1 <= |ordered| <= |cs| && ordered[0] == leaf
    invariant Distinct(ordered) && InRange(ordered, |cs|)
    invariant current == ordered[|ordered|-1]
    invariant |visited| == |cs| && forall j :: 0 <= j < |cs| ==> (visited[j] <==> j in ordered)
    invariant IssuerWalk(cs, ordered)
    decreases |cs| - |ordered|
  {
    var next := IssuerOf(cs, cs[current]);
    if next.None? || visited[next.v] {
      break;
    }
    DistinctBound(ordered, |cs|, next.v);
    ordered := ordered + [next.v];
    visited := visited[next.v := true];
    current := next.v;
  }
  chainLen := |ordered|;
  ghost var chain := ordered;

  var i := 0;
  while i < |cs|
    invariant 0 <= i <= |cs|
    invariant |ordered| >= chainLen && ordered[..chainLen] == chain
    invariant Distinct(ordered) && InRange(ordered, |cs|)
    invariant forall j :: 0 <= j < i ==> j in ordered
    invariant forall k :: chainLen <= k < |ordered| ==> ordered[k] < i && !(ordered[k] in chain)
    invariant forall k :: 0 <= k < |ordered| ==> (ordered[k] < i || ordered[k] in chain)
    invariant forall a, b :: chainLen <= a < b < |ordered| ==> ordered[a] < ordered[b]
  {
    if !visited[i] {
      ordered := ordered + [i];
    }
    i := i + 1;
  }
  CoverLength(ordered, |cs|);
}

// ---------------------------------------------------------------------------
// A consequence worth stating on its own: a bundle that is one well-formed
// chain, given in any order, comes out leaf to root with no warning.
//
// Well-formed: subjects are distinct, key identifiers are absent (so only the
// Issuer DN -> Subject DN fallback links certificates), and some ordering
// `path` of the bundle links each certificate's issuer to the next one's
// subject, ending at a self-signed root.

ghost predicate SubjectsDistinct(cs: seq<Cert>) {
  forall i, j :: 0 <= i < j < |cs| ==> cs[i].subject != cs[j].subject
}

ghost predicate NoKeyIds(cs: seq<Cert>) {
  forall i :: 0 <= i < |cs| ==> cs[i].ski.None? && cs[i].aki.None?
}

ghost predicate WellFormedChain(cs: seq<Cert>, path: seq<nat>) {
  |cs| > 0 && SubjectsDistinct(cs) && NoKeyIds(cs) &&
  IsPermutation(path, |cs|) &&
  (forall i :: 0 <= i < |cs| - 1 ==> cs[path[i]].issuer == cs[path[i+1]].subject) &&
  SelfSigned(cs[path[|cs|-1]])
}

// With distinct subjects, the DN lookup finds the one certificate with that
// subject.
lemma SubjectLookup(cs: seq<Cert>, s: nat, j: nat)
  requires SubjectsDistinct(cs) && j < |cs| && cs[j].subject == s
  ensures LastSubject(cs, s) == Some(j)
{
  var r := LastSubject(cs, s);
  if r.v != j {
    assert cs[r.v].subject == cs[j].subject;
    if r.v < j {} else {}
  }
}

// In a well-formed chain the issuer of each certificate is the next one on
// the path, and the root issues itself.
lemma IssuerFollowsPath(cs: seq<Cert>, path: seq<nat>, m: nat)
  requires WellFormedChain(cs, path) && m < |cs|
  ensures m < |cs| - 1 ==> IssuerOf(cs, cs[path[m]]) == Some(path[m+1])
  ensures m == |cs| - 1 ==> IssuerOf(cs, cs[path[m]]) == Some(path[m])
{
  reveal IssuerOf();
  if m < |cs| - 1 {
    SubjectLookup(cs, cs[path[m]].issuer, path[m+1]);
  } else {
    SubjectLookup(cs, cs[path[m]].issuer, path[m]);
  }
}

lemma PathIndexOf(path: seq<nat>, n: nat, j: nat) returns (m: nat)
  requires IsPermutation(path, n) && j < n
  ensures m < n && path[m] == j
{
  assert j in path;
  var i :| 0 <= i < |path| && path[i] == j;
  m := i;
}

// LeafSpec picks the start of the path.
lemma WellFormedLeaf(cs: seq<Cert>, path: seq<nat>, l: nat)
  requires WellFormedChain(cs, path) && LeafSpec(cs, l)
  ensures l == path[0]
{
  var n := |cs|;
  if n == 1 {
    assert l < 1 && path[0] < 1;
    return;
  }
  // The only unused certificate is path[0].
  forall j | 0 <= j < n
    ensures Unused(cs, j) <==> j == path[0]
  {
    var m := PathIndexOf(path, n, j);
    if m > 0 {
      IssuerFollowsPath(cs, path, m - 1);
      reveal IsIssuer();
      assert IsIssuer(cs, j);
    } else {
      // Not self-signed: its issuer is the next subject, a different one.
      assert cs[path[0]].issuer == cs[path[1]].subject;
      assert path[0] != path[1];
      if path[0] < path[1] {} else {}
      assert !SelfSigned(cs[j]);
      // Issued nothing: every issuer is path[k+1] or the root.
      reveal IsIssuer();
      if IsIssuer(cs, j) {
        var i :| 0 <= i < n && IssuerOf(cs, cs[i]) == Some(j);
        var k := PathIndexOf(path, n, i);
        IssuerFollowsPath(cs, path, k);
        if k < n - 1 {
          assert path[k+1] == path[0];
        } else {
          assert path[n-1] == path[0];
        }
        assert false;
      }
    }
  }
  assert Unused(cs, path[0]);
}

lemma WellFormedChainOrdersLeafToRoot(cs: seq<Cert>, path: seq<nat>, ordered: seq<nat>, chainLen: nat)
  requires WellFormedChain(cs, path)
  // what OrderCerts ensures about its result
  requires IsPermutation(ordered, |cs|) && LeafSpec(cs, ordered[0])
  requires 1 <= chainLen <= |cs| && IssuerWalk(cs, ordered[..chainLen])
  requires var nx := IssuerOf(cs, cs[ordered[chainLen-1]]); nx.None? || nx.v in ordered[..chainLen]
  ensures ordered == path
  ensures chainLen == |cs|  // so no broken-chain warning
{
  var n := |cs|;
  WellFormedLeaf(cs, path, ordered[0]);
  // The walk equals the path on its whole length.
  var k := 1;
  while k < chainLen
    invariant 1 <= k <= chainLen
    invariant forall m :: 0 <= m < k ==> ordered[m] == path[m]
  {
    assert IssuerOf(cs, cs[ordered[k-1]]) == Some(ordered[k]);
    IssuerFollowsPath(cs, path, k - 1);
    if k - 1 == n - 1 {
      assert ordered[k] == ordered[k-1];
    }
    k := k + 1;
  }
  // It cannot have stopped early: the next step was fresh.
  if chainLen < n {
    IssuerFollowsPath(cs, path, chainLen - 1);
    var nx := path[chainLen];
    assert IssuerOf(cs, cs[ordered[chainLen-1]]) == Some(nx);
    assert nx in ordered[..chainLen];
    var m :| 0 <= m < chainLen && ordered[..chainLen][m] == nx;
    assert path[m] == path[chainLen];
  }
  assert ordered[..chainLen] == ordered;
}

// ---------------------------------------------------------------------------
// Conformance vectors. `dafny run formal/chain_order.dfy` prints one line per
// case: the bundle, then the order and the walk length OrderCerts produced.
// internal/cert/chain_conformance_test.go runs the Go orderCerts on the same
// bundles and requires the same order, and a warning exactly when the walk
// length is short of the bundle size.
//
// Fields per certificate: subject issuer ski aki ca, with -1 for an absent
// key identifier. Subjects are 0..2; issuer 3 and aki 2 never match.

method PrintCert(c: Cert) {
  var ski: int := if c.ski.Some? then c.ski.v else -1;
  var aki: int := if c.aki.Some? then c.aki.v else -1;
  print c.subject, " ", c.issuer, " ", ski, " ", aki, " ", if c.isCA then 1 else 0;
}

function OptOf(x: nat): Option<nat> { if x == 0 then None else Some(x - 1) }

function CertOf(code: nat): Cert {
  // code < 288: subject(3) issuer(4) ski(3) aki(4) ca(2)
  var subject := code % 3;
  var issuer := (code / 3) % 4;
  var ski := (code / 12) % 3;
  var aki := (code / 36) % 4;
  var ca := (code / 144) % 2;
  Cert(subject, issuer, OptOf(ski), OptOf(aki), ca == 1)
}

method Emit(cs: seq<Cert>)
  requires |cs| > 0
{
  var ordered, chainLen := OrderCerts(cs);
  var i := 0;
  while i < |cs| {
    if i > 0 { print ";"; }
    PrintCert(cs[i]);
    i := i + 1;
  }
  print " => ";
  i := 0;
  while i < |ordered| {
    if i > 0 { print " "; }
    print ordered[i];
    i := i + 1;
  }
  print " | ", chainLen, "\n";
}

method Main() {
  // Every single-certificate bundle.
  var code := 0;
  while code < 288 {
    Emit([CertOf(code)]);
    code := code + 1;
  }
  // A fixed pseudo-random sample of larger bundles (64-bit LCG).
  var state: nat := 20261211;
  var n := 2;
  while n <= 5 {
    var count := 0;
    while count < 250 {
      var cs: seq<Cert> := [];
      while |cs| < n {
        state := (state * 6364136223846793005 + 1442695040888963407) % 18446744073709551616;
        cs := cs + [CertOf((state / 65536) % 288)];
      }
      Emit(cs);
      count := count + 1;
    }
    n := n + 1;
  }
}
