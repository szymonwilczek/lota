.. SPDX-License-Identifier: MIT
.. Copyright (C) 2026 Szymon Wilczek

==========================
Installing LOTA on your PC
==========================

A game you play, or one you want to play, asks your PC to prove it is running
the software it says it is. LOTA is the part on your side that does the
proving. This page walks through installing it from the beginning. It assumes
nothing: every term is explained where it first appears, and every command is
one line to copy.

You need a Linux PC, about half an hour, and one or two restarts.

.. contents:: On this page
   :local:
   :depth: 1

What leaves your PC
===================

Before any of it: LOTA does not read your files, your messages, your browser
or anything you type. What it sends is a short statement, signed by a chip on
your motherboard, that says three things.

* **How this PC booted.** Not what is on it -- a set of numbers that the
  firmware and the boot loader record as the machine starts. They change if
  the kernel is replaced; they say nothing about your documents.
* **Which programs asked to be protected.** A game that uses LOTA asks for
  itself to be protected while it runs. The statement carries the identity of
  those programs and nothing about the rest.
* **When the statement stops being valid.** They are short-lived on purpose.

A publisher that runs its own checking server also receives the full record
the firmware and the boot loader keep as the PC starts. It includes the kernel
command line, which names your disk by its ID. The full list is in
:ref:`lota-install-what-leaves`.

The statement is not a permanent identifier of you. Each publisher gets its
own key on your machine, so the key and its certificate tie your PC to no
other publisher. What a publisher reads still describes the same PC to every
publisher, and two that compare it can tell it is one PC.
``lota-agent --allow-publisher`` says so when you agree to a publisher.

A publisher added as on this page gets reports only while a game of theirs is
running, and they stop when you close it. One added with ``--reporting
continuous`` and a checking server gets them all the time, and so does one
``lota-install`` adds with ``--verifier``. One with no checking server gets
none.
Apart from reports, the PC talks to the publisher's certificate authority on
its own: after you agree to the publisher, to renew its certificate when a
third of the certificate's life is left, and to get a new one when the chip no
longer holds the key the old one names. Each exchange carries the chip's own
certificate and no report.

You can remove it at any time; :ref:`the last section <player-removing>` says
how.

Will my PC work?
================

Three things have to be true, and every one of them is a firmware feature your
PC either has or does not. Check before installing anything -- these commands
only read::

    [ -d /sys/firmware/efi ] && echo UEFI || echo BIOS
    ls /dev/tpmrm0
    mokutil --sb-state

On a PC that is ready, they answer like this::

    UEFI
    /dev/tpmrm0
    SecureBoot enabled

The middle one repeats the path back when the chip is there. When it is not,
it says ``ls: cannot access '/dev/tpmrm0': No such file or directory``.

If any of the three answers differently, the PC is not ready *yet*. Every case
is covered under :ref:`player-when-it-stops` below, with what to do about it.
Two of them are settings you can change; one of them is not.

Installing the package
======================

LOTA is packaged for Fedora. Pick either channel -- they ship the same
thing, built two ways.

**The project's COPR repository**, rebuilt from source for each Fedora
release::

    sudo dnf copr enable szymon-wilczek/lota
    sudo dnf install lota-agent

**The project's own signed repository**, which serves pre-built packages::

    sudo dnf config-manager addrepo --from-repofile=https://lota.szymon-wilczek.me/rpm/lota.repo
    sudo rpm --import https://lota.szymon-wilczek.me/rpm/RPM-GPG-KEY-lota
    sudo dnf install lota-agent

Either way ``dnf`` refuses anything the project's key did not sign, so a
tampered package does not install.

Installing the package does not switch LOTA on. It puts the files in place;
the next section does the rest.

.. _player-from-source:

Building it yourself
--------------------

Where neither repository is reachable, the same files are built from the
source tree. It needs the build tools, and the build takes a few minutes on a
laptop::

    sudo dnf install git make gcc clang llvm golang bpftool \
        libbpf-devel openssl-devel tpm2-tss-devel libseccomp-devel \
        systemd-devel dbus-devel elfutils-libelf-devel \
        selinux-policy-devel glibc-devel.i686 libatomic.i686
    git clone https://github.com/szymonwilczek/lota
    cd lota
    make all

``glibc-devel.i686`` and ``libatomic.i686`` build a 32-bit copy of the LOTA
library for the parts of Steam that start a game. Without them the build
works, but the install stops and says so: without that copy every launch
leaves an error in the Steam log.

LOTA ships a kernel component that it refuses to load unless somebody signed
it, and building it yourself makes you that somebody. Generate a key, sign
with it, install::

    ./build/lota-agent --gen-signing-key $HOME/lota-enforcement
    make sign-bpf SIGNING_KEY=$HOME/lota-enforcement.key \
        SIGNING_PUBKEY=$HOME/lota-enforcement.pub
    sudo make install SIGNING_PUBKEY=$HOME/lota-enforcement.pub

The two commands say what they wrote. ``make`` echoes the long command it is
about to run first, and the ``INF:`` line is the agent noting that it locked
itself down before touching a key::

    lota-agent: INF: hardening: applied no_new_privs, dumpable=0
    Generated Ed25519 keypair:
      Private key: /home/you/lota-enforcement.key
      Public key:  /home/you/lota-enforcement.pub

    lota-agent: INF: hardening: applied no_new_privs, dumpable=0
    Signed: build/lota_lsm.bpf.o
    Signature: build/lota_lsm.bpf.o.sig
    Signed: build/lota_lsm.bpf.o.sig

The private half is yours and stays on this PC. The public half is installed
beside the component, and the agent checks the signature against it every time
it starts -- which is why the path is passed to the install as well.

This route puts the files in place and changes nothing else, exactly as
``dnf install`` does. The next section is the rest, either way.

Finishing the install
=====================

One command drives the rest::

    sudo lota-install

It works in 12 steps. Before each one it says what it is about to change
and why, and waits for you to agree. Nothing is changed silently, and you can
stop at any step.

Some of the steps need a restart to take effect, because the parts they
switch on run during boot and cannot be started in a machine that is already
up. The installer says so when it reaches one, and running ``sudo
lota-install`` again after the restart picks up where it left off, not starting
over.

To see where things stand without changing anything, ask for a report::

    sudo lota-install --status

It prints every step and what it found::

    [lota-install] LOTA Guided Install <version>
    [lota-install] Hardware-rooted attestation for this host
    [lota-install] stage 1/12: Preflight: Hardware and Host Requirements
    [lota-install]   already satisfied: Preflight: Hardware and Host
        Requirements - TPM 2.0 present, Secure Boot on, tooling found
    [...]
    [lota-install] stage 12/12: Self-check & summary
    [lota-install]   already satisfied: Self-check & summary - Ready: floor
        satisfied, service running, and no publisher added yet - add one
        with lota-agent --add-publisher. The attestation round-trip runs
        during an install; this report performs nothing.

    0 of 12 stages need work.

(Each stage prints on one long line; the indented continuations above are
wrapped to fit this page.)

**"0 of 12 stages need work" is the finish line.** Your PC is installed.

Note what the last line says: *no publisher added yet*. That is expected,
and the next section adds one.

Adding a publisher
==================

The publisher of a game is the company that checks your PC, and LOTA answers
only to publishers you add. The publisher gives you the address of its
certificate authority, a certificate file and, if it runs its own checking
server, that server's address. Put the file under ``/etc/lota/``, where the
service can read it, and add the publisher::

    sudo cp publisher-ca.pem /etc/lota/
    sudo lota-agent --add-publisher ca.example \
        --ca-cert /etc/lota/publisher-ca.pem --server verifier.example

Leave out ``--server`` when the publisher names no checking server. The
command prints the publisher's ID and the two commands to run next. The first
records that you agree to answer to this publisher, and says what it will
see::

    sudo lota-agent --allow-publisher <ID>

The second lets the running service pick the publisher up::

    sudo systemctl try-reload-or-restart lota-agent lota-attest

LOTA does not enrol with a publisher before you agree. A game of theirs that
asks first is told that your consent is missing, and you give it with the
command above.

.. _player-when-it-stops:

When it stops and asks for something
====================================

The installer stops, not guess. It prints ``BLOCKED`` followed by what
it found and what to do. These are the ones a real PC runs into.

Secure Boot is turned off
-------------------------

The most common one. Secure Boot is the firmware feature that makes your PC
refuse to boot a kernel nobody signed; LOTA cannot stand in for it, and there
is no way around it::

    [lota-install]   BLOCKED: Preflight: Hardware and Host Requirements -
    Secure Boot is off. It is a firmware setting, so LOTA cannot turn it on
    for you -- and it cannot be worked around either: Secure Boot is the
    machine-independent anchor a verifier uses to conclude the kernel it is
    talking to is the one the distribution signed. The firmware to change is
    the one on this <your PC's make and model>. Run 'systemctl reboot
    --firmware-setup' to reboot straight into firmware setup; this firmware
    accepts that request. [...] The setting is called Secure Boot and usually
    sits under a Security or Boot heading; set it to Enabled, save, and re-run
    lota-install. Turning it on keeps distribution kernels bootable; only
    modules built locally (DKMS, akmods) need their key enrolled once with
    'mokutil --import'.

The message names your own machine and the route into its firmware, because
the menu differs between makes and even between two revisions of one model.
Follow what it prints rather than a guide written for somebody else's PC.

Turning Secure Boot on does not stop your distribution's kernels from booting.
The one thing it affects is a driver you built yourself -- a graphics driver
installed outside the distribution's packages is the usual case -- which needs
its key enrolled once, with the ``mokutil --import`` the message names.

There is no TPM, or it is switched off
--------------------------------------

The TPM is a small chip (or a feature of your processor) that holds the key
your PC signs with. Without one there is nothing to sign with::

    [lota-install]   BLOCKED: Preflight: Hardware and Host Requirements - No
    TPM 2.0 device (/dev/tpmrm0). Enable the TPM (Intel PTT / AMD fTPM /
    discrete) in firmware setup. LOTA's hardware root of trust cannot exist
    without it.

Most PCs sold in the last decade have one, and it is often *on* by default.
It is in the same firmware setup as the Secure Boot setting above,
usually under Security, named PTT on Intel boards and fTPM on AMD boards. Turn
it on, save, and run ``sudo lota-install`` again.

If the firmware has no such setting at all, the machine genuinely does not
have one, and nothing on this page will make it work. That is the end of the
road for that PC, but thank you for your interest in the project.

The PC boots in the old BIOS mode
---------------------------------

Not a setting LOTA can fix from inside the running system::

    [lota-install]   BLOCKED: Preflight: Hardware and Host Requirements - This
    host booted via legacy BIOS/CSM, not UEFI. BIOS is unsupported: it
    measures neither the firmware and Secure Boot state the verifier pins nor
    an EFI variable the event log can carry, so the initramfs helper, the
    agent and the verifier each refuse such a host. Switch the firmware to
    UEFI mode and reinstall.

Read that last sentence carefully: **reinstall**. A system installed in BIOS
mode does not start booting in UEFI mode because the firmware setting changed
-- the disk is laid out differently. Switching the firmware to UEFI and
reinstalling the distribution is what it takes, and that erases the disk.

It is a real dead end for an existing install, and worth knowing before you
spend an evening on it. Nothing else on this page helps here.

The kernel needs boot settings it does not have yet
---------------------------------------------------

Step 5 checks that the running kernel enforces a floor: signed drivers, kernel
lockdown, file integrity checking, and an IOMMU that keeps devices from
reading memory they were not given. If it does not, the installer offers to
add the missing boot parameters for you, explains that they take effect at the
next boot and that removing them undoes it, and waits for you to agree.

Say yes and restart. There is nothing to type and nothing to undo afterwards.

The IOMMU is the one part a boot parameter cannot always switch on. When the
firmware has it turned off, the installer says so and stops: turn on Intel
VT-d or AMD-Vi in the firmware setup, then run the installer again.

It says a restart is needed
---------------------------

It means it. The boot-time parts of LOTA -- the early lock on the measurement
a game will read, and the kernel settings above -- exist to run before
anything else on the machine does, so they cannot be switched on from inside a
system that is already running.

Restart, then run ``sudo lota-install`` again. It resumes at the first step
that still needs work; the ones already done stay done.

Games that run through Steam
============================

This is the one step that asks you to type something into a game, and it
applies to any game launched through Steam -- every Proton (Windows) title and
most native Linux ones. Steam runs games inside a container that cannot see
LOTA unless it is told to.

Run this from your normal user account, **not** with ``sudo``::

    lota-steam-setup

It checks everything on the way and then prints the exact line to use::

    [...]
    === Steam Launch Options ===

      For games launched through Steam's pressure-vessel container
      (any Proton title and most native Linux titles on Steam),
      the LOTA socket must be bind-mounted into the container, and
      so must the directory the hook writes its status and token
      into -- otherwise those files land inside the container and
      nothing on this machine can read them.  The wrapper asks for
      both itself, so the line to paste into the game's Properties
      -> General -> Launch options is this one:

        LOTA_HOOK_LOG_LEVEL=info lota-proton-hook %command%

    [...]
    [OK]   All checks passed.  LOTA Steam integration is ready.

Copy it from your own terminal rather than from this page, because the check
above it is the part that matters: it tells you whether this account has a
socket to reach at all.

In Steam, right-click the game, choose **Properties**, and paste the line into
**Launch options** as a single line. Repeat for each game that uses LOTA.

If it tells you a restart is needed first, that is the per-account setup:
``sudo lota-steam-setup --register-uid`` records the account that needs a
socket, the agent reads that when it starts, and it takes effect at the next
boot. The command says so before it changes anything.

Is it actually working?
=======================

After the install, and before you have played anything, your PC will say it is
**not attested**, and that is correct. A publisher added as on this page gets
reports only while one of their games is running, so a PC at the desktop
reports to nobody -- that is the privacy property from the top of this page,
not a broken install.

So the check has two halves.

**Is the service running?** ::

    systemctl is-active lota-agent

::

    active

**Is it reaching a game?** With the game running, from your own account::

    lota-steam-setup --verify

It reports the socket as ready only when this account can actually open it,
and prints who owns it when it cannot -- which is the answer for an account
that is not in the ``lota`` group.

For a Steam game specifically, the bridge writes its state to a file you can
read while the game is up::

    cat "$XDG_RUNTIME_DIR/lota-hook/lota-status"

::

    LOTA_ATTESTED=1
    LOTA_OFFLINE=0
    LOTA_FLAGS=0x0000001f
    LOTA_VALID_UNTIL=1789908913
    LOTA_ATTEST_COUNT=60
    LOTA_FAIL_COUNT=1
    LOTA_UPDATED=1789908848
    LOTA_PID=10093
    LOTA_PROTECTED=0

Two of those lines are the answer. ``LOTA_ATTESTED=1`` means the game is
getting what it asked for. ``LOTA_OFFLINE=1`` means the bridge cannot reach
the agent -- check the service above, and check that the launch options were
pasted into *this* game. The file is left behind when the game exits, so read
``LOTA_UPDATED`` (a Unix timestamp) before trusting what it says.

An empty ``lota-hook`` directory with the game running has one other cause,
and the bridge says which::

    lota-hook: /run/user/1000/lota-hook is inside this container, so the host
    cannot read the status or the token written there; launch the title
    through lota-proton-hook, which shares it

The game's launch options do not start it through ``lota-proton-hook``, so
the files stay inside the game's container. The game still gets its token,
but nothing outside it can read the files. Pasting the line from
``lota-steam-setup`` fixes it.

If a game still refuses to start, the thing to send its support is what those
commands print. It tells them in one line whether the problem is on your PC or
on theirs.

.. _player-removing:

Pausing and removing it
=======================

**Pausing** is deliberately awkward, and the reason is worth a sentence.
LOTA's job is that a cheat cannot switch it off mid-game without the game
seeing it, so it cannot be killed like an ordinary program, and starting it
again takes a restart::

    sudo lota-install --pause

or::

    sudo lota-agent --shutdown

or::

    sudo systemctl stop lota-agent

It explains itself before doing anything. Pausing needs a ``y``: the capital
``N`` in the prompt is the answer it takes if you press Enter, and ``q`` walks
away the same way::

    [lota-install] Pausing stops the agent through its own graceful path
    ('lota-agent --shutdown', which 'systemctl stop lota-agent' runs too). No
    signal can stop the agent - the anti-tamper hook blocks them - so this path
    is the only way down.
    [lota-install] On the way down the agent poisons its TPM measurement slot
    (PCR 14) on purpose, so this boot can no longer attest. That is the
    security contract: resuming therefore needs a reboot (see --resume).
    [lota-install] A game the agent protects ends with it, so save and close
    any that is running first.
    [lota-install] Pause the agent now? [y/N, q to quit]
    [lota-install] Left running. Nothing changed.

Starting it again is ``sudo lota-install --resume``, which offers to reboot
and defaults to not doing it. A paused PC boots and works normally; the agent
just refuses to run until the restart, so nothing else takes over the machine
in the meantime.

**Removing** it is the ordinary uninstall. If you also mean to remove
``/var/lib/lota`` (below), first run this for each publisher ``sudo lota-agent
--list-publishers`` shows: it frees the slot the publisher's key takes in the
chip::

    sudo lota-agent --forget-publisher <ID>

Then::

    sudo dnf remove lota-agent

This also takes back what the installer changed: the boot parameters it added
or removed, the SELinux module, and the early-boot step that locks LOTA's slot
in the security chip. It rebuilds the boot image of every installed kernel, so
it can take a minute or more. Restart the PC afterwards to start without them.

If the installer has no record of adding a boot parameter, it leaves it in
place and prints the command that removes it. Those are standard kernel
settings and harm nothing on their own.

``/etc/lota`` and ``/var/lib/lota`` stay behind. The second holds the consent
you gave each publisher and the certificate each one issued, which is why a
reinstall picks up where the last one left off. Removing it is a separate
command::

    sudo rm -rf /var/lib/lota

That one is final for your consents and certificates: each publisher has to
be agreed to again. It does not make the PC new to a publisher. A publisher
knows this PC by the security chip on its motherboard, which no command here
changes, so once you agree again it recognises the same PC, and a ban it
placed on this PC still applies.

Where to next
=============

* Every detail of the 12 steps, for somebody who wants to read ahead:
  :doc:`the guided install reference <../admin-guide/lota-install>`.
* What a publisher receives and what they can do with it:
  :ghsrc:`examples/anticheat-integration.rst`.
* What LOTA is defending against, in full:
  :doc:`the threat model <../security/threat-model>`.

And if a sentence here still does not land
==========================================

Select this whole page, copy it, and paste it into whichever chat assistant
you already use, with your question underneath. The page is written to survive
that: it says what the tool does, what it refuses, and what it prints, so an
assistant reading it has everything it needs to explain a step in whatever
words work better for you -- or to translate the lot into your language.

Two things worth keeping in mind. Whatever you paste goes to whoever runs that
assistant, so paste the page freely and think twice about the output of your
own terminal. And an assistant will sound just as confident when it invents a
command as when it repeats one from here -- if the two disagree, this page and
the installer's own words are the ones that were run on real hardware.
