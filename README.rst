.. SPDX-License-Identifier: MIT
.. Copyright (C) 2026 Szymon Wilczek

==============================
Linux Open Trusted Attestation
==============================

Linux Open Trusted Attestation, or LOTA, is a Linux attestation and
runtime-integrity framework.

It lets a remote verifier or game server decide whether a host was enrolled
through a manufacturer-backed TPM, booted into an approved firmware and Secure
Boot state, runs the expected LOTA agent image, and enforces the configured
runtime gates through BPF LSM.

Games, anti-cheats, and fleet tools are built on LOTA, using its host
attestations to make their own access and policy decisions.

Trust chain overview
====================

The production trust chain is::

    TPM 2.0 EK certificate -> Attestation CA (1) -> LOTA agent (2) -> Verifier / SDK consumer (3)

    (1) Attestation CA
      - verifies EK roots
      - runs TPM2 credential activation
      - issues an AIK certificate

    (2) LOTA agent
      - owns TPM interaction
      - measures boot and runtime state
      - loads signed BPF LSM policy

    (3) Verifier or SDK consumer
      - checks AIK certificate trust
      - verifies TPM quote freshness
      - enforces PCR, boot, runtime, and token policy

Each step has its own page:

- how the Attestation CA validates an EK certificate and issues an AIK one:
  `Documentation/admin-guide/bringup/ca-enrollment.rst
  <Documentation/admin-guide/bringup/ca-enrollment.rst>`_
- what the verifier checks in a round, including the AIK certificate:
  `Documentation/verifier/index.rst <Documentation/verifier/index.rst>`_
- the attestation token and the PCRs it quotes:
  `Documentation/agent/tokens.rst <Documentation/agent/tokens.rst>`_
- how a relying party interprets boot measurements from PCRs 0, 1, 7, and 14:
  `Documentation/agent/boot-evidence.rst
  <Documentation/agent/boot-evidence.rst>`_
- code mapped into a protected process:
  `Documentation/agent/runtime-measurement.rst
  <Documentation/agent/runtime-measurement.rst>`_
- what BPF LSM blocks from reaching a protected process:
  `Documentation/agent/protection.rst <Documentation/agent/protection.rst>`_
- host checks run every time the agent starts:
  `Documentation/admin-guide/bringup/gate-matrix.rst
  <Documentation/admin-guide/bringup/gate-matrix.rst>`_

For the complete security boundary, read
`Documentation/security/threat-model.rst
<Documentation/security/threat-model.rst>`_.

Quick start
===========

* Install LOTA on your PC: see
  `Documentation/player/index.rst <Documentation/player/index.rst>`_
* Bring up a production host: see
  `Documentation/admin-guide/bringup/index.rst
  <Documentation/admin-guide/bringup/index.rst>`_
* Build the tree: ``make all``
* Report a vulnerability: see `SECURITY.md <SECURITY.md>`_
* Contribute a patch: see `CONTRIBUTING.rst <CONTRIBUTING.rst>`_

Documentation
=============

The documentation, grouped by what the reader does with LOTA, is at
https://lota.szymon-wilczek.me and under
`Documentation/ <Documentation/index.rst>`_.

Licensing
=========

Userspace is MIT (`LICENSE <LICENSE>`_). BPF programs are GPL-2.0-only
(`LICENSE.GPL-2.0-only <LICENSE.GPL-2.0-only>`_). Every source file carries an
``SPDX-License-Identifier`` naming the license that applies to it.
