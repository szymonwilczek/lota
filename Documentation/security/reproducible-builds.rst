.. SPDX-License-Identifier: MIT
.. Copyright (C) 2026 Szymon Wilczek

===================
Reproducible builds
===================

A release is built so that a checkout of its tag, built again with the same
toolchain, gives the same bytes. The release workflow
(:ghsrc:`.github/workflows/release.yml`) hashes the artifacts into a
``SHA256SUMS`` manifest and signs the manifest with cosign, so a user can
check that the artifacts came from the tag and from that workflow. The
RPMs get a second manifest, ``SHA256SUMS-fedora``, signed the same way
(`The packages`_).

The build
=========

.. code-block:: console

   $ make reproducible-build

builds ``make all`` with three variables exported
(:ghsrc:`Makefile`):

``SOURCE_DATE_EPOCH``
  ``REPRO_SOURCE_DATE_EPOCH`` when it is set to a non-empty value, in a
  checkout or outside one; otherwise the commit time of ``HEAD``. Without
  either the target stops::

     reproducible-build: no commit time to read and REPRO_SOURCE_DATE_EPOCH is unset.

``TZ``
  ``UTC``.

``LC_ALL``
  ``C``.

It ends with::

   Reproducible build complete (SOURCE_DATE_EPOCH=..., TZ=UTC, LC_ALL=C)

The container image targets take the same ``SOURCE_DATE_EPOCH``
(:doc:`../admin-guide/container-images`).

Timestamps
----------

No source embeds the time of the build: nothing uses ``__DATE__`` or
``__TIME__``, and no code reads ``SOURCE_DATE_EPOCH``.

Absolute paths
--------------

C and BPF objects are compiled with ``-ffile-prefix-map=$(CURDIR)=.``, and
the Go binaries with ``-trimpath``, so the directory of the checkout leaves
no trace in the output.

Version control
---------------

``go build`` stamps each Go binary with the commit it was built from: the
revision, the commit time, and whether the tree had changes. ``go version
-m`` prints the stamp:

.. code-block:: console

   $ go version -m build/lota-verifier | grep vcs
           build   vcs=git
           build   vcs.revision=...
           build   vcs.time=...
           build   vcs.modified=false

A tree with an untracked or changed file is stamped ``vcs.modified=true``.
``build/`` is ignored by git, so a build into it leaves the stamp at
``false``; a ``BUILD_DIR`` outside ``.gitignore`` does not. A tree with no
git checkout, such as an extracted source archive, gets no stamp, and its Go
binaries differ from the release. ``make`` rebuilds a Go binary only when
its sources change, so a binary keeps the stamp of the build that wrote it;
a check starts from an empty ``build/``.

Version
-------

``lota-agent``, ``lota-install``, the four shared libraries and the 32-bit
hook carry the version from ``VERSION``. ``LOTA_VERSION_STRING`` on the
``make`` command line replaces it, and changes their bytes.
``lota-pcr14-lock``, the Go binaries and the BPF object carry no version.

Toolchain
=========

The output depends on the compiler, the linker, Go and libbpf, so a rebuild
uses the versions the release used. The release workflow builds on GitHub's
``ubuntu-24.04`` runner with the distribution's GCC, Clang and LLVM, libbpf
v1.4.6 built from source and the newest Go 1.26 release from the Go
project. A distribution's build of the same Go release is another toolchain:
``go version`` names its experiments after the version, such as
``X:nodwarf5``. The released files name the compiler and Go versions:

.. code-block:: console

   $ readelf -p .comment lota-agent
   $ go version lota-verifier

The BPF object carries no ``.comment``; its Clang is the one of the runner
image, which the workflow run log names.

``lota-attest-ca`` is built with cgo, for its PKCS#11 signer, and links the
build host's C library dynamically.

On x86_64, ``make all`` builds the 32-bit half of the Wine hook when the
compiler links a ``-m32`` program. That needs a 32-bit C library and
``libatomic``: on Ubuntu ``gcc-multilib``, on Fedora ``glibc-devel.i686``
and ``libatomic.i686``. Without them the build ends with::

   note: the 32-bit half of the Wine hook needs a multilib toolchain (...); this tree cannot be installed as it is

and gives no ``build/lib32/liblota_wine_hook.so``, so the manifest's 32-bit
hook cannot be checked.

CI builds every pull request and every push to ``main`` and ``lota-next``
twice into ``build/``, from two paths and in two time zones, hashes the
files of the manifest in both and compares the hashes. A Go binary not
stamped ``vcs.modified=false`` fails the job. A second job builds the RPMs
twice the same way in the builder image and compares their
``SHA256SUMS-fedora``
(:ghsrc:`.github/workflows/reproducible-builds.yml`, :doc:`../dev-tools/ci`).

Reproducing a release
=====================

Build the tag in a fresh clone, into ``build/``, and copy the files of the
manifest into ``build/release``:

.. code-block:: console

   $ git clone https://github.com/szymonwilczek/lota.git
   $ cd lota
   $ git checkout vVERSION
   $ make reproducible-build
   $ make release-stage

The release workflow runs ``make check-version-tag`` before the build. On a
commit with a tag, it stops when ``VERSION`` is not the tag without its
``v``::

   ERROR: VERSION (...) does not match current git tag ...

The manifest names twelve files: ``lota-agent``, ``lota-install``,
``lota-verifier``, ``lota-attest-ca``, ``lota-pcr14-lock``,
``liblotagaming.so``, ``liblotaserver.so``, ``liblota_wine_hook.so``,
``liblota_anticheat.so``, ``lota_lsm.bpf.o``, ``liblota_wine_hook-i386.so``
and ``VERSION``. The release workflow stages and hashes the same list,
``RELEASE_ARTIFACTS`` in the :ghsrc:`Makefile`. ``make release-stage``
empties ``build/release`` and copies each file there under its manifest
name: the 32-bit hook from ``build/lib32/liblota_wine_hook.so``, ``VERSION``
from the top of the tree. It stops when a file is missing, and on x86_64
when the compiler cannot link a ``-m32`` program. Check the hashes there:

.. code-block:: console

   $ cd build/release
   $ sha256sum -c /path/to/SHA256SUMS

``make release-manifest`` stages the files and writes their hashes to
``build/SHA256SUMS`` in the format of the release manifest.

Verifying the signature
=======================

The release workflow signs ``SHA256SUMS`` with cosign without a key, under
the workflow's GitHub identity. ``SHA256SUMS.cosign.bundle``, attached to
the release, carries the signing certificate and the proof of its entry in
the Rekor transparency log:

.. code-block:: console

   $ cosign verify-blob \
         --bundle SHA256SUMS.cosign.bundle \
         --certificate-identity-regexp \
           '^https://github\.com/szymonwilczek/lota/\.github/workflows/release\.yml@refs/tags/v' \
         --certificate-oidc-issuer https://token.actions.githubusercontent.com \
         SHA256SUMS

A valid signature says that the release workflow, run for a ``v`` tag,
produced the manifest. Verify it before checking the artifacts against the
manifest.

The packages
============

The release workflow builds the RPMs in
``ghcr.io/szymonwilczek/lota/rpm-builder:VERSION``, an image it builds from
:ghsrc:`packaging/rpm/builder/Containerfile`, pushes and signs with cosign
under the same identity. The image is Fedora 44 at a fixed digest,
upgraded, with the packages :ghsrc:`packaging/rpm/builder/packages` names,
at the versions the Fedora repositories hold on the day of the build. The
job attests an SPDX SBOM of the image to its digest, under the same
identity. ``make rpm-builder`` builds the image (``CONTAINER_ENGINE``,
default ``podman``). An image built on another day can hold other
versions, so a release is rebuilt in the image of that release.

The job runs ``make reproducible-build``, ``make sign-bpf`` with its
enforcement key, ``make packages`` and ``make release-manifest-fedora`` in
that image. Fedora's toolchain builds the binaries, so they are not the
files of ``SHA256SUMS``.

``make release-manifest-fedora`` unpacks each RPM of ``build/packages`` into
``build/release-fedora/NAME/``, ``NAME`` being the RPM file name without
``.rpm``, writes its header fields to ``NAME.header`` beside it and hashes
both into ``build/SHA256SUMS-fedora``
(:ghsrc:`scripts/verify-rpm-release.sh`). The header fields are the name,
version and architecture; the mode, owner, group, flags and link target of
each file; the scriptlets, triggers and dependencies. Build time and host,
file times and signatures are not covered, so the GPG signature the job
adds afterwards (:doc:`../admin-guide/dnf-repo`) leaves the manifest
valid. The job signs it into ``SHA256SUMS-fedora.cosign.bundle``.

Checking a package
------------------

Verify the manifest as above, with ``SHA256SUMS-fedora`` and its bundle,
then check the RPMs against it:

.. code-block:: console

   $ make verify-rpm-release RPM_MANIFEST=SHA256SUMS-fedora RPM_DIR=rpms
   PASS: lota-agent-.../usr/lib/lota/lota_lsm.bpf.o.sig verifies against enforcement.pub
   PASS: the RPMs in rpms match SHA256SUMS-fedora

It needs ``rpm``, ``rpm2archive``, ``tar`` and ``openssl``, and installs
nothing. ``RPM_DIR`` can hold some of the packages. A file that differs or
a package the manifest does not name fails with a diff of the manifest
lines, an RPM that does not unpack fails without one, and the enforcement
object must verify against the key the agent package ships beside it.

Rebuilding the packages
-----------------------

Verify the builder image of the release:

.. code-block:: console

   $ cosign verify \
         --certificate-identity-regexp \
           '^https://github\.com/szymonwilczek/lota/\.github/workflows/release\.yml@refs/tags/v' \
         --certificate-oidc-issuer https://token.actions.githubusercontent.com \
         ghcr.io/szymonwilczek/lota/rpm-builder:VERSION

and its SBOM, which lists the packages the image holds:

.. code-block:: console

   $ cosign verify-attestation --type spdxjson \
         --certificate-identity-regexp \
           '^https://github\.com/szymonwilczek/lota/\.github/workflows/release\.yml@refs/tags/v' \
         --certificate-oidc-issuer https://token.actions.githubusercontent.com \
         ghcr.io/szymonwilczek/lota/rpm-builder:VERSION |
         jq -r '.payload | @base64d | fromjson | .predicate.packages[] |
                "\(.name) \(.versionInfo)"'

Then rebuild the tag in the image, from a checkout of the tag:

.. code-block:: console

   $ make rebuild-rpm-release RPM_MANIFEST=SHA256SUMS-fedora \
         RPM_BUILDER_IMAGE=ghcr.io/szymonwilczek/lota/rpm-builder@sha256:...

It clones ``HEAD`` under ``TMPDIR`` (default ``/var/tmp``), runs the
job's build in the image with an enforcement key of its own and compares
the manifests. The lines of the object's signature and key cannot match
and are skipped, whatever they hold; every other line must match.

Scope
=====

``SHA256SUMS`` covers the twelve files above, and ``SHA256SUMS-fedora``
the packages. Other jobs of the same workflow attach the Helm chart to the
release, and push the container images to ``ghcr.io``:

Container images
  Built with ko and signed with cosign under the same identity, and not
  attached to the release (:doc:`../admin-guide/container-images`). The
  ``lota-attest-ca`` of the manifest loads its signing key from a file or
  from a PKCS#11 token (:doc:`ca-key`).

Helm chart
  Packaged, pushed to ``ghcr.io`` and attached to the release, unsigned
  (:doc:`../admin-guide/helm-chart`).

``SHA256SUMS`` has no ``lota_lsm.bpf.o.sig``. The agent loads the BPF
object only with a signature its enforcement key verifies
(:doc:`../bpf/index`), so a deployment that installs the manifest's object
signs it with its own key, ``make sign-bpf``
(:doc:`../admin-guide/packages`). The ``lota-agent`` package ships the
object with the signature and key of the release.
