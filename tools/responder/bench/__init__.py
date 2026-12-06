"""Acceptance harness for ARCH-341 S8.

Two layers live here:

* the bench environment (``paths``, ``relay``, ``tokens``, ``stubs``, ``node``)
  which reproduces design section 3.1: one host, two loopback nodes, a cuttable
  relay, throwaway keys, a harness-owned marker and no production data;
* the A11 fixture inventory (``a11``) driven through the real ``Responder``
  against an on-disk node B, with an injected clock and a kill point at every
  D2 transition.

The package never imports production data.  Every path it touches is inside a
run root that carries ``.bench-marker`` and that was created by this harness.
"""
