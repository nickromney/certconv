# Formal proofs

`chain_order.dfy` is a Dafny model of the certificate chain ordering in
`internal/cert/chain.go` (`orderCerts` and `leafIndex`), which `certconv chain`
and `OrderChainFromPEM` use to put a bundle into leaf → intermediate → root
order.

Run: `make verify-proofs` (or `dafny verify formal/*.dfy`; Dafny 4.11). It
should report `0 errors`. The pre-push hook runs it when `dafny` is installed
and skips it otherwise.

## What is proved

For every non-empty bundle, of any size and with any subjects, issuers, key
identifiers and CA flags:

- `OrderCerts` returns a permutation of the bundle: every certificate exactly
  once, none dropped, none repeated (`IsPermutation`). The pigeonhole lemmas
  `DistinctBound` and `CoverLength` carry this.
- The walk from the leaf terminates, even when issuers form a cycle (the loop's
  `decreases` clause, discharged by `DistinctBound`).
- The output starts with the leaf `LeafSpec` defines: the first unused
  end-entity certificate, else the first unused CA, else the first end-entity
  certificate, else the first certificate ("unused" means it issued nothing in
  the bundle and is not self-signed). `LeafSpecUnique` shows this names
  exactly one certificate, and `LeafIndex` (a statement-for-statement model of
  the single-pass Go loop with its early return) is proved to compute it.
- The first `chainLen` entries are the issuer walk from the leaf (`IssuerWalk`:
  each entry's issuer, by AKI → SKI and then Issuer DN → Subject DN, is the
  next entry), and the walk went as far as it could: it stopped at a
  certificate with no issuer in the bundle, or one whose issuer it had already
  visited.
- The remaining entries are the unreached certificates in input order, so the
  broken-chain warning appears exactly when `chainLen` is short of the bundle.
- `WellFormedChainOrdersLeafToRoot`: a bundle that is one well-formed chain
  (distinct subjects, no key identifiers, linked issuer to subject and ending
  at a self-signed root), given in any order, comes out exactly leaf to root
  with no warning.

Mutating the model (swapping the leaf fallback order, dropping the orphan
pass, dropping the visited check, first-write-wins lookups, not skipping
self-signed certificates) makes verification fail, so the specification is
not vacuous.

## How the model is tied to the Go code

The model is not compiled into the binary. Instead `Main` in
`chain_order.dfy` prints 1288 conformance vectors (every single-certificate
bundle over the model's small domain, and a fixed pseudo-random sample of
bundles of 2 to 5 certificates, about 60% of them with a broken chain).
`make proof-vectors` writes them to
`internal/cert/testdata/chain_order_vectors.txt`, and
`TestOrderCerts_MatchesVerifiedModel` requires the real `orderCerts` to give
the same order, and the same warning, on each.

## What is assumed (the trusted gap)

- The Go code and the model agree beyond the vectors. They are written to
  correspond line for line, and the vectors exercise every branch, but this
  is testing, not proof. Re-run `make proof-vectors` after changing either.
- A DN is compared as a string: `pkix.Name.String()` is trusted to be a
  faithful key (two certificates with equal strings are treated as the same
  name, as the Go code does). The model uses a number per distinct string.
- Go map semantics: building `skiMap` and `subjectMap` in index order keeps
  the last index for a repeated key. The model's `LastSki` and `LastSubject`
  encode that.
- Out of scope: PEM decoding and re-encoding, `CertBlockDER`, X.509 parsing
  (`parsePEMCerts`), and the `ChainEntry` fields. Those stay covered by the
  example tests in `chain_test.go` and `chain_order_test.go`, which are kept.
- No `assume`, `{:axiom}` or `{:verify false}` is used.
