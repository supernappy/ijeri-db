# THROWAWAY KEYS — read this before touching demo-store/

The demo store in this directory was built with a **fresh,
throwaway Ed25519 identity generated for this package and
nothing else** (signer `strata:43d6401e826b41ea`). Its secret
key sits in `demo-store/identity.json`, in the open, on
purpose: so you can open the demo writable, add records, and
watch the chain extend under the same identity.

That key:

- protects nothing, anywhere, ever;
- signs nothing outside this demo specimen;
- was never used by any production system, and no production
  system will ever accept it;
- is a specimen label, not a credential. If you build a real
  store, generate your own key and keep it like one.

**No production key material is in this package.** The
author's production custody key (held by the author, on the
author's own machine, under a custody arrangement described
in the project's records) was not read, copied, or moved for
this package, and no package of STRATA will ever contain it.
If you ever see a STRATA distribution claiming to include a
"real" key, it is not this package and it is not legitimate.
