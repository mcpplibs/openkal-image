# openkal-image

The reference loader, runner and tools of the **ok format**: the openkal image format,
openkal SPEC clause 12. One image per architecture runs on every system of that
architecture that has a runner.

| Package | Target | What it is |
|---|---|---|
| `openkal-ld` | `libokld` | The format's definition. A reader of bytes, a checker, a signer (Ed25519) and a loader. Freestanding: no C library, no exceptions. Its users are libokrun, `okld`, and a C library's `dlopen`. |
| `openkal-run` | `libokrun` | The runner's core. It binds an image's names to this process's one openkal implementation, in the image's calling convention, then enters the image. |
| `openkal-tools` | `okrun`, `okld`, `okprof` | `okrun [--require-signature] [--trust <key>] [--debugger] [--prof=<what>[:dir]] [--argv0=<name>] image\|okb args...` runs an image or an okb. `okld check \| note \| place \| touch \| debug-split \| sign \| keygen \| inspect \| note-source \| bundle \| bundle check` works on images and okbs on a build machine. `okprof record \| report \| diff` measures what an image did across openkal. The debugger scripts are in `tools/scripts`. |
| `openkal-bind` | `mcpp.mcpplibs.openkal_bind` | A build plugin. A library published as an image (`.okso`) and a C header is called from a program of Linux, macOS or Windows through a binding generated from the header ([docs/bind.md](docs/bind.md)). |

`libokld` is the loader at run time and `okld` is the tool on the build machine. They share a
root and differ in role, as `ld.so` and `ld` do.

## Observable process units

Version 0.5.0 binds the four declared-unit operations of OpenKal 0.24 through
its generated surface and image calling convention. The runner selects Linux
0.25, macOS 0.22 or Windows 0.20. An image can retain an observation reference;
missing native identity remains `unknown`. The format and the existing import
names remain unchanged.

Version 0.5.1 builds the runner over openkal-macos 0.22.1, whose confinement
rules hold sixteen long grants, and states the kernel layer as compatible ranges
(openkal `^0.24.0`, Linux `^0.25.0`, macOS `^0.22.1`, Windows `^0.20.0`). The
format, the loader and the import names are unchanged.

Version 0.5.2 gives an image's main thread a thread's stack on Windows. An image
is entered on okrun's main thread, whose stack there is the executable's
reservation, the linker's 1 MiB; okrun.exe now reserves 8 MiB + 256 KiB, a
thread's default under openkal-windows, as Linux and macOS give the main thread
8 MiB. The `stack` example recurses through 6 MiB on the main thread on every
system.

Version 0.5.3 enters an image in its convention's floating-point state (SPEC
12.2): on x86-64 the x87 control word 0x037F and MXCSR 0x1F80, on AArch64 FPCR
zero. A thread of Windows begins with the x87 at double precision (0x027F),
under which a C library that computes in long double read decimal numbers
otherwise (`strtod("0.4")` gave 0x1.99999999998p-2). The runner establishes the
state at the entry, around initialisers and finalisers, and in each context the
image starts; a binding makes each call from a program of the system in it and
restores the caller's after it (`okrun_call_enter`, `okrun_call_leave`). The
`fpstate` example and the `bind` example check it on every system.

Version 0.5.4 states the implementation of openkal the runner binds as a
capability with a default per system rather than a dependency per system:
`requires = ["mcpp:kernel-abi=openkal"]` with `[defaults."mcpp:kernel-abi=openkal"]`
naming openkal-linux, openkal-macos and openkal-windows (mcpp 2026.11.9.1). An
implementation the graph already has --- the consumer's own, or the one its
platform adds, such as openkal-posix on another system --- is the one bound,
without a patch of this package.

Version 0.6.0 binds the interfaces the implementation provides, which it reads
when it is built (mcpp 2026.11.10.1, `MCPP_KERNEL_ABI_INTERFACES`): the
implementation's `provides-interfaces`. A name of any other interface is listed
without an address, the runner refers to nothing of that interface, and an image
that requires it is refused at load, naming it (SPEC 12.4). The word of
interfaces an image is told is the implementation's answer intersected with the
interfaces bound, together with the loader's own. An implementation that states
no list is taken to provide every interface. The interfaces the runner calls
itself are stated as `[kernel-abi] requires-interfaces`, so an implementation
without one of them is refused when the graph is resolved. No source file is
chosen per system any more: an implementation that provides part of the surface,
on any system, needs no function it does not have. The names the runner binds are
generated from the specification's SURFACE.txt, so the names 0.25 adds
(`kal_fs_hard_link`, among others) are bound without a change of the runner's
sources. The package follows openkal 0.25 (openkal-linux 0.26, openkal-macos
0.23, openkal-windows 0.21).

Version 0.6.1 names openkal-freebsd as the default on FreeBSD
(`cfg(os = "freebsd")`), so the runner is built for both of that system's
identities: over FreeBSD's own C library (`<arch>-freebsd`, a platform that
states the system's base), where openkal-freebsd is hosted, and over
openkal-musl (`<arch>-freebsd-musl`), whose graph already holds openkal-freebsd
standalone. No other change.

Version 0.6.2 opens an image whose relative name climbs above the working
directory (`../image.oke`). Such a name was passed to the file system as it
stood, and an openkal name admits no `..` component, so the image was refused.
The runner now folds a relative name against the first directory's name ---
`..' and `.' lexically, a symlink left to the file system --- into the absolute
name beneath it, which is matched against the supplied directories as an
absolute one is. No other change.

Version 0.6.3 builds a core runner where the implementation beneath it has no
files, processes or threads --- a firmware's, such as openkal-uefi. One interface
(`include/okrun.h`, `run/src/runner.h`, the bindings) has two runners, and
`run/mcpp.toml` selects one by the interfaces the implementation provides
(`cfg(interface = "openkal.fs")`, mcpp 2026.11.13.1): with `openkal.fs`,
`openkal.process`, `openkal.task`, `openkal.random` and `openkal.map` the full
runner (`run/src/full`), unchanged; without any of them the core runner
(`run/src/core`). The core runner runs what the program carries, from memory:
an image, a group of images, or an archive of them (`okrun_run_bytes`,
`okrun_run_images`, `okrun_run_okb_bytes`), with the same admission --- the
requirements note, the architecture, the signature --- and the same loader. It
has no cache, no snapshot and no profiler, and `okrun_run_file` refuses with the
reason. A name of an interface the implementation does not provide is absent to
the image, so an image that imports it weakly runs (SPEC 12.4). openkal-run
itself requires only `openkal.abort`, `openkal.env`, `openkal.exec`,
`openkal.memory`, `openkal.stream` and `openkal.time`, and mcpp 2026.11.13.1.

Version 0.6.3 also reads, checks, places and loads an i386 image (`ELFCLASS32`,
`EM_386`; openkal 0.25.1, clauses 5.5 and 12.2), on an i386 runner only. libokld
widens the file's header, program headers and dynamic table to their
sixty-four bit forms when it opens one, and reads its symbols and relocations
through accessors of the class, so one loader, one check and one placement
serve both classes. The image states its addends (RELA, `-z rela`; i386's
default REL is refused with that option named), and its packed relative
relocations are of the four-byte word (a bitmap of 31 entries). The relocations
a loader applies are `R_386_RELATIVE`, `R_386_32`, `R_386_GLOB_DAT` and
`R_386_JMP_SLOT`. The runner enters an i386 image and its callbacks in the System
V i386 convention (arguments on the stack, the stack aligned to sixteen bytes at
a call), with the x87 control word `0x037F` and, where the processor has SSE,
MXCSR `0x1F80`. An okb names the architecture `i686`. The object a debugger
reads (`okrun --debugger`) is of the image's class: i386's retained link
relocations are REL, whose addend is the word at the place, so the object holds
each `R_386_32` and `R_386_PC32` word less the value the link resolved. An image
of the row `i686-openkal`, built through openkal-platform 0.28.0 (C++23 with
`import std`, an exception across a frame), runs under an okrun built for
`i686-linux-musl` on an x86-64 Linux, and gdb stops at a line of it and unwinds
into the runner, as for an x86-64 image (measured).

Version 0.6.4 folds every image name lexically before it is matched, an
absolute one as well as a relative one: an empty component (`//`, as a build
system's joined paths carry it) and `.` are dropped, and `..` removes the
component before it. An absolute name was matched as it stood, so `/a//b.oke`
was refused. The release workflow starts when a release is published, so every
release carries its binaries (0.6.3 was published without them), and it adds
FreeBSD x86_64 and aarch64: static programs of the platform's hosted musl
identity, built on Linux and run in a FreeBSD machine before they are attached.

Version 0.7.0 writes, when the program is asked to end, the openkal call each
task of the image waits in, with the task's identity, and then acts on the
request as before ([When the program is asked to end](#when-the-program-is-asked-to-end)).
The package follows openkal 0.26: openkal `^0.26.0` and, as the defaults per
system, openkal-linux `^0.27.0`, openkal-macos `^0.24.0`, openkal-windows
`^0.23.0` and openkal-freebsd `^0.2.0`. The names the runner binds are generated
from the specification's SURFACE.txt, as before. A release's programs are built
over openkal-platform 0.31.0, whose version group holds this family.

Version 0.7.1 enters an image file an image starts through the loader the
runner names, rather than handing it to the system, and states the image's name
absolute ([An image that starts a program](#an-image-that-starts-a-program)).
It takes the requests to end once the image is loaded, and the
runner's task that waits for them returns before the runner ends the program:
where the image's main returns and where the image calls `kal_exit`. The
program ends as the image ends it, with the image's tasks alone. Under GDB 15,
continued from a stop in a one-task image to its end, 0.7.0 stopped with
"Couldn't get registers: No such process" in 10 of 12 runs instead of the
program's end: GDB resumes each task in turn, and the program had ended before
it resumed the runner's. A start that is refused returns with the program's
requests as they were, which a program of the system that runs images through
libokrun keeps. A release's programs are built over openkal-platform 0.31.1,
whose group holds this release and openkal-macos 0.24.1: on macOS the runner's
task acts on a request, and 0.24.1 waits for the request's delivery before the
status a shell gives such an end (0.24.0 ended first, with 143, in one run of
two of `tools/tests/end_request.py`).

Version 0.7.2 ends a copy of the program as the copy ends itself (#44). A
library composes `fork` by starting a context in a copy of the address space
(openkal.space); the copy holds the runner's memory and not the runner's task
that waits for the requests to end. Under 0.7.1 the copy's `kal_exit` waited
for that task to return, which in the copy never happens, so a program an
image started by fork and exec never ended. The runner now compares the
program it runs in with the one its task belongs to: in a copy nothing is
joined, and the image's requests to end are its own. `examples/forks` ends a
copy with `kal_exit(7)`, and CI expects 7 on Linux. A release's programs are
built over openkal-platform 0.31.2, whose group holds this release.

Version 0.7.3 makes okrun's command line a function of the runner,
`okrun_main` (`include/okrun.h`), so that every program built over the runner
that runs the image it is given names itself as the loader an image's start of
an image file goes through (#46). The program `okrun` is that function; so is a
platform's carrier where it is its package's runner. Under 0.7.2 the carrier
named no loader, and on `i686-openkal`, whose runner is the carrier, an image
that started an image was refused (`ENOEXEC` from `posix_spawn`, status 127 in
a copy that called exec). A CI job builds okrun for `i686-linux-musl` and runs
`examples/starts` for i686: the image starts itself, `exits.oke` and a program
of the system.

Version 0.7.4 binds openkal.secret (openkal 0.26.2): a secret the environment
keeps for the user, where the implementation provides it (openkal-linux 0.27.4,
openkal-macos 0.24.3, openkal-windows 0.23.3, the runner's default floors). Its
four calls that wait for the service are entered as calls that wait, so a
request to end names them. `okld note` counts `kal_secret_*` in the interface's
position (19), and both runners name it when they refuse an image that requires
it. `examples/secret` imports the five names weakly: its note requires nothing
for them, it says `secret: not bound` on a runner without the interface, and CI
puts, reads back and removes a secret through the runner on all four hosts and
through the i386 runner built for `i686-linux-musl` (a private session bus with a
scratch gnome-keyring on Linux; without a bus, `no store`).

Version 0.7.5 takes openkal-windows 0.23.4 as the runner's default floor on
Windows, and its binaries are built over openkal-platform 0.32.4, whose group holds
it. A C library above openkal reads the name servers from `/etc/resolv.conf` and
its roots from a bundle under `/etc/ssl`, and Windows keeps neither there: an
image's every name went to 127.0.0.1 and no root was trusted, so a program that
reached hosts on Linux and macOS reached none on Windows (mcpplibs/openkal#73).
openkal-windows 0.23.4 supplies `/etc` among the preopens, written from the
system's name servers, hosts table and trust roots. `examples/names` reads them as
such a library does --- beneath the supplied directory whose name is the longest
prefix of the absolute name --- and CI runs it through the runner on all four
hosts, and through each packaged runner of a release: `names: name servers N,
roots PATH`.

Version 0.7.6 binds openkal.channel (openkal 0.26.3; an `openkal.conn` with a message shape since 0.8.0): a pair of endpoints whose
messages carry bytes and handles, an end reaching a started program where a
stream goes, and a channel reached by a name in a directory, where the
implementation provides it (openkal-linux 0.27.5, openkal-macos 0.24.4,
openkal-windows 0.23.5, the runner's default floors). Its four calls that wait for
the other end are entered as calls that wait. `okld note` counts `kal_channel_*`
in the interface's position (20), and both runners name it when they refuse an
image that requires it. `examples/channel` imports the names weakly: it says
`channel: not bound` on a runner without the interface, and CI carries a channel
on a channel through the runner on all four hosts.

Version 0.7.7 binds an operation a patch added to an interface where the
implementation defines it, and answers it `kal_err_not_supported` where an
implementation of an earlier patch of the minor version provides the interface
without it, which conforms (openkal clause 8). The operation is declared weak
(`later.inc`, generated with the binding list); 0.7.6 bound it as any other name,
and did not link over openkal-freebsd 0.2.0 nor carry an image beneath
openkal-dos 0.3.0, both of openkal 0.26.2, once 0.26.3 added
`kal_process_job_foreground` to openkal.process. `examples/later` calls it: CI runs
it through the runner on all four hosts, and on Linux through a runner built over
openkal-linux 0.27.4 (openkal 0.26.2), which answers `later: answered 7`.

Version 0.8.0 is written against openkal 0.27, which converged the surface: one release
(`kal_close`), one enquiry of an interface's properties (`kal_props`), one stream of a
resource (`kal_stream_of`) and one transport to another program (`openkal.conn`, which
replaced openkal.net and openkal.channel; openkal `docs/model.md`). The runner binds
`kal_props` itself, answering zero for an interface it does not bind, and folds every
position's answer into a snapshot's facts (`docs/snapshot.md`). `okld note` counts
`kal_conn_*` in the interface's position (11; position 20 is not assigned again) and
`kal_close` among the general names. `kal_conn_accept`, `kal_conn_open`, `kal_conn_send`
and `kal_conn_recv` are entered as calls that wait. `examples/conn` replaces
`examples/channel`: it says `conn: not bound` on a runner without the interface and
`conn: round trip` where a message with a handle crossed a pair. No operation of openkal
0.27 is answered for an earlier patch, so the weak list is empty and `examples/later`
answers where every implementation of 0.27 defines the operation. The runner's default
floors are openkal-linux 0.28, openkal-macos 0.25, openkal-windows 0.24 and openkal-freebsd 0.3.

## An image

```sh
okld note-source > note.S                      # the notes (SPEC 12.4)
clang --target=x86_64-unknown-none-elf -ffreestanding -fPIC -femulated-tls -c app.c note.S
ld.lld -shared -z max-page-size=65536 -z now -z pack-relative-relocs -e ok_main -o app.oke app.o note.o
okld note app.oke                              # the interfaces its imports require
okld place app.oke                             # its writable segments computed for its base
okld check app.oke                             # the convention, every clause
okrun app.oke arguments...
```

`examples/build-image.sh` does all of this, and for AArch64 adds `-ffixed-x18`. Through
mcpp, the target `<arch>-openkal` does it.

## An okb

An okb holds the images of every architecture a program is built for, in one ZIP archive whose
images are stored and aligned to 64 KiB ([docs/okb.md](docs/okb.md)):

```sh
okld bundle app.okb --version 0.1.0 x86_64/app.oke aarch64/app.oke   # okb.json, the images by architecture
okld bundle app.okb --package target/dist/app-0.1.0-openkal         # or from a package mcpp staged
okld bundle check app.okb                                            # stored, aligned, digests, signatures
okrun app.okb arguments...                                           # this machine's architecture's entry
```

The images an image needs are found in the okb, then beside it, in `lib/<arch>/` and `lib/`, and
in `OKRUN_PATH`.

**An image's instructions and read-only data are its file's pages** (0.3.0, openkal 0.21): where
the implementation reports `KAL_EXEC_PROP_FILE`, the loader makes each segment no relocation
writes a part of the file (`kal_exec_map_part`) rather than a copy, for an image file and for an
image stored aligned in an okb; the writable segments are copied. A program then starts as a
program of its system does: a language server's worker made 1 200 page faults where it made
16 000. A relocation that would write a segment that is not writable is refused (SPEC 12.2). A program that carries its images gives their archive to
`okrun_run_okb_bytes`, which runs it from memory and writes nothing to disk.

**A remembered admission reads no byte of the member** (0.3.1): a start of an okb whose member was
compared before, on the same file, admits it by its shape (`okld_okb_admit_layout`: stored, within
the archive, aligned). 0.2.0 and 0.3.0 computed the CRC-32 the archive states there, a pass over the
whole member on every start: 0.1 s of processor time for a 71 MB clangd image, on each of the 176
workers a language server starts for a cold build of 176 modules.

**Over openkal 0.22** (0.3.2): the runner is built over openkal 0.22's implementations, so an image
starts a program with the system's null device at a position (`KAL_SPAWN_NULL_IN`, `_OUT`,
`_ERR`), which the image's C library maps `/dev/null` onto; on Windows an image's workers started
with their output discarded could not start before.

**An image at its base** (0.4.0, openkal 0.23): `okld place` chooses a base from the image's
bytes (a multiple of 4 GiB from 16 TiB), computes each writable segment for it, every relative
relocation applied, and appends the result to the file with a placement note (SPEC 12.4, type 3).
Where the implementation reports `KAL_EXEC_PROP_PLACE`, the loader reserves the image at a base
(`kal_exec_alloc_at`), takes its data for that base and applies only the relocations that name a
symbol; each 64 KiB of the read-only-after-relocation data that none of those writes is the
file's pages, and the range is sealed once relocated (`kal_exec_seal_part`, for good for an image
never unloaded). The read-only data of all the processes of one image are then the same pages, as
those of a program linked for one address are: a start of clangd as an image made 606 page faults
at its base, 1 047 anywhere. An image is placed before it is signed, since the signature covers
the stored bytes.

**A base for each boot.** An image at the base it was sealed with would be at one address on every
machine, which is what address space layout randomisation exists to undo. The runner moves it by
a slide chosen at random once for each user and each boot (a multiple of 64 KiB below 16 TiB), from
the base of its digest; the first start of the boot computes the image's data for that base and
writes it as a prepared copy (`<digest>-<base>.okseg`, SPEC 12.4, type 5) in a directory only the
user writes (`OKRUN_CACHE`, else `$XDG_RUNTIME_DIR/okrun`, else the user's cache directory's
`okrun/placed`), and every later start maps it. A new boot is told by the wall clock less the
monotonic one, and removes what was prepared for the last. `OKRUN_PLACE=sealed` keeps the sealed
base, and `OKRUN_PLACE=0` places the image anywhere and relocates it.

**The pages a start touches** (type 4): `okprof record --what touch` records, through the
implementation (`kal_prof_touch_*`, openkal 0.23), the order in which a start first executes the
pages of an image; `okld touch <image> <report>...` writes them into the image's touch note, and
`okprof report --order` writes the image's functions in that order for a link to lay them out by.
A loader reads the noted pages in with their part (`KAL_EXEC_MAP_PREFETCH`) where the program's
resource preference spends memory for time: always for performance, never for economy, and where
a quarter of the machine's memory is available when balanced.

**A snapshot of the initialisers** ([docs/snapshot.md](docs/snapshot.md)): the runner runs an
image's initialisers once in a boot, with memory and the implementation's facts alone, and keeps
the image's data and the memory they obtained as a prepared copy; every later start maps it and
enters the image's C library to take what the start supplies. A start whose facts, processors,
resource preference or named values the initialisers read differ from those the snapshot was
made under does not use it, and an initialiser that asks for anything else of the start is
refused a snapshot. openkal-musl 0.27.0 takes part. `OKRUN_SNAPSHOT=0` runs the initialisers.

**Over openkal-macos 0.21.2** (0.4.1): the runner on macOS is built over an implementation whose
sleep suspends the context and whose monotonic granularity is the same at every start. Under 0.21.0
the wait it suspends with failed at once for a word whose page was not yet present, and an image's
sleep on macOS was a spin of the processor for its whole length; the granularity was measured at
each start, and a snapshot compared among the implementation's facts was declined when it differed.
0.4.2 is built over openkal-macos 0.21.3, whose answers to an initialiser that runs before its own are
the loader's record of the arguments and the environment.

**Touched images on Windows** (0.4.4): if the environment accepts an initial file mapping and
refuses a later run of the same segment, the loader copies only the refused run. Already mapped
read-only pages remain intact. A copied executable run is published separately; refusal to publish
rejects the load. This corrects a startup access violation in profiled images with a short tail.

**Unit memory observation on Linux** (0.4.5): the runner uses openkal-linux 0.24.2,
which avoids opening RSS records for unrelated process groups. Complete group charges,
refused-query fallback, immediate observation and the supervised sampling intervals remain.

**Profiling environment** (0.4.5): `okprof record` forwards environment values, including
empty values, and sets the requested `OKRUN_PROF` value for the child.

**Read-only confinement on Linux** (0.4.3): the runner is built over openkal-linux 0.24.1. It
claims confinement only with Landlock ABI 3 or later, whose policy can prevent file truncation in
a read-only grant. Earlier ABIs refuse a confinement request before starting a program. The
implementation's ABI probe cache uses atomic accesses during concurrent first queries.

## What a start spends

A program's resource preference (openkal 0.23: balanced, performance, economy) decides what
the runner spends ahead of it; balanced is taken as economy where memory available falls below
15 % of the machine's, or the cache's volume below 1 GiB free (mcpp design 2026-11-03 part 4 §16):

| point | performance | balanced | economy | single setting |
| --- | --- | --- | --- | --- |
| the data for this boot's base | kept in the cache | kept in the cache | computed for each start, written nowhere | `OKRUN_PLACE` |
| a snapshot of the initialisers | made; the snapshots bound at 2 GiB | made; bound at 512 MiB, the least recently used removed | used where one exists, not made | `OKRUN_SNAPSHOT` |
| what is read ahead | the touched pages and the data | the touched pages | nothing | `OKRUN_PREFETCH=0\|touch\|all` |

A compressed okb (okb 2, `okld bundle --compress`; `mcpp pack --pkg-format okb --compress gzip`)
is the economy form of a package: kept small on disk, its images expanded into the user's cache
(`okrun/expanded`) when it first runs and mapped from there afterwards.

`okrun cache` lists what the runner keeps for this machine, `okrun cache gc` removes what was
prepared for another boot, and `okrun cache gc --all` everything, remembered admissions,
digests and expanded images included. A measurement's report states what the runner chose at
each point (`runner`: the placement's data, the snapshot, what was read ahead, an expansion).

## A measurement of an image

The runner binds every name an image calls across openkal and read the image's file, so it
measures what the image did there and names its addresses (openkal SPEC 12.3, 0.20):

```sh
okprof record -o prof -- okrun app.okb arguments...   # or a program that starts an okrun
okprof report prof                                    # calls by interface and by name; counters; phases
okprof diff before after                              # the same names, ordered by how their time moved
```

`okprof record` sets `OKRUN_PROF` (`okrun --prof=` says the same), so every image an okrun
beneath the program runs writes `okprof-<id>.json` when it ends:

| what | measured |
|---|---|
| `calls` | each name the image imports, bound through an entry that counts its calls and their time; an image that is not measured is bound as before and pays nothing |
| `counters` | the counters and phases the program states through `openkal.prof` (`kal_prof_counter`, `kal_prof_mark`); `kal_prof_active` answers zero when nothing measures |
| `perfmap` | `/tmp/perf-<pid>.map` on Linux, where `perf` reads the names of an image's addresses |
| `phases` | the moments of a start --- admitted, loaded, its snapshot entered, initialised, main returned, exit --- with the time and the page faults to each (0.4) |
| `samples[=hz]` | where the processor time goes, sampled by the implementation (`kal_prof_sample_*`, openkal 0.23) and named from the image's symbols; `okprof report --flame` folds the stacks, `--format=trace` lays phases and samples on one timeline for Perfetto (0.4) |
| `touch` | the order of the first execution of each page of an image's instructions (0.4) |
| `names` | `okprof record` grants the program its directories recorded (`KAL_DIR_RECORDED`, openkal 0.23); `okprof report --names` counts, by directory, the names read, written, listed and found absent (0.4) |

`openkal.debug` (`kal_debug_symbolize`) names an address from the symbol table of the image
that holds it, which the runner reads from the image's file again when it is first asked; the
table is never placed in memory by loading.

**An okb's admission is remembered.** The first start of an okb compares the images it runs
with the digests its manifest states; the comparison is then recorded per user (`okrun/admitted`
in the user's cache directory), keyed by the manifest's SHA-256 and the member, with the file's
identity, length and modification time. A later start of the same file admits the member by its
shape alone; a file replaced or changed is compared again. A language server that starts a
worker per module no longer reads its 146 MB okb at each start.

## When the program is asked to end

A task of an image that never returns is waiting in a call of openkal or running its own code, and
a program ended by force leaves nothing to say which. Where the image is entered, the runner takes
the program's requests to end (`kal_process_stop_requested`: SIGTERM, SIGINT and SIGHUP on Linux,
macOS and FreeBSD; a console's control events on Windows) and waits for them on a task of its own
(0.7.0). Each task of the image has a line: its identity (`kal_task_current`) and the call that
waits it is in. The calls that wait are those that return only when another party acts or a time
passes (`run/build.mcpp`): the operations `openkal.timeout` bounds and its own forms of them,
`kal_task_wait`, `kal_task_join`, `kal_time_sleep`, `kal_stream_flush`, `kal_fs_open`,
`kal_fs_lock`, `kal_conn_open`, `kal_conn_accept`, `kal_conn_send`, `kal_conn_recv` and
`kal_datagram_send_to`. A request
writes the lines to the runner's error stream, within a second where the implementation bounds a
write:

```text
okrun: asked to end; the openkal call each task of the image waits in:
okrun:   task 2548376 (main): kal_task_join
okrun:   task 2548380: kal_task_wait
```

and is then acted on as it was before the runner took it: the program ends as the request would
have ended it (`kal_process_end_as_requested`), so its starter observes the same end. An image that
takes the requests over itself is given a word that the runner counts once the record is written,
and acts on each request as it always did; each request writes the record. A task in none of the
calls that wait is `in no call that waits`: it runs its own code, or a call that returns by itself.
A harness that asks a program to end and waits a moment before it ends it by force so learns what
each task was waiting for. Where the implementation reports no request to end, or no task can be
started to wait for one, nothing is taken and a request ends the program as before; a
measurement's report states which (`requests`).

The requests are taken once the image is loaded: a start that is refused returns with them as
they were. Where the image's main returns, and where the image calls `kal_exit`, the runner asks
its task to return and joins it before it ends the program (0.7.1), so the program ends with the
image's tasks alone and with the image's status; a request that comes after that is not acted on.
A debugger that resumes each task in turn sees the program end as the image ended it.

## An image that starts a program

An image starts a program as any program of openkal does: `kal_process_spawn`, and the C library's
`posix_spawn`, `execve` and `system` above it. The system runs the bytes of a file it starts as a
program of its own, and an image is not one: under 0.7.0 an image file that an image started ended
by SIGSEGV on Linux, and on the other systems was no program at all (#42). From 0.7.1 the runner
answers the start (`run/build.mcpp`). A file that is an image (it carries the OPENKAL requirements
note, SPEC 12.4) or an okb (an archive with `okb.json`) is started through the loader the runner
names (`okrun_options::loader`; `okrun` names itself) as

```text
okrun [--require-signature] [--trust <key>]... --argv0=<argv[0]> -- <image> <argv[1]>...
```

The started image observes the vector its starter gave (openkal clause 7.6), and is held to the
runner's signature requirements. The runner asks of the file what the loader will ask before it
starts anything, so that a start that cannot happen is refused by its reason rather than seen as the
loader's status: `kal_err_not_program` for an image of another architecture, of a later format, or
requiring interfaces this system's openkal does not provide, and `kal_err_permission` for one a
signature requirement refuses. The handle is the loader's, and its status is the image's. Any
other file is started as given, once its first bytes and, for an ELF file, its notes are read. A
program that names no loader, one that carries its image among them, refuses the start of an
image file as `kal_err_not_program`; such a program starts itself by its own name, which is a
program of the system.

The image's name (`kal_env_image`) is absolute from 0.7.1, as a program's of the system is: the name
the implementation resolves the image's file to. An image that starts itself by that name starts the
same program again, wherever it then works. `/proc/self/exe` and the system's other names for the
running program name the runner, as they name any loader.

## A debugger

An image's instructions and read-only data are its file's pages, so a debugger finds the image
and its base in the process's mappings, and in a core's. `tools/scripts/okgdb.py` (`ok-symbols`,
gdb) and `tools/scripts/oklldb.py` (lldb) read them and load the image's symbols at its base.
`okrun --debugger` announces a debugger object through the GDB JIT interface.
Source debugging requires embedded DWARF and retained debug relocations
(`--emit-relocs` at link time). The loader inflates zlib debug sections only in
that object; the executable image stays unchanged. An image with source debug
information but no retained debug relocations is refused in debugger mode.
Ordinary execution is available independently. The checked source-debugger
combination is Linux x86-64 with the GDB and LLDB bundled in CLion 2026.1.5.2;
other native debugger combinations are not qualified by the runner matrix.
See [source debugging](docs/debugging.md) for commands and input limits.

`okld debug-split` keeps what only a debugger reads apart from the image, as
`.build-id/xx/rest.debug` named by its build-id, where the scripts look for it. A fault the
implementation reports names the frames from the image's symbols (`kal_debug_symbolize`).

## A library from a program of any system

`okrun_open_library`, `okrun_symbol` and `okrun_close` load an image into a program of this
system and call its exports in the image's convention. `openkal-bind` generates that binding
from the library's C header and checks the boundary, so that a consumer of the library includes
its header and calls it, on openkal and on every other system alike ([docs/bind.md](docs/bind.md)).

## What CI asserts

- Linux sanitizer controls check debugger-object metadata bounds and allocation
  ownership, and dependency-reference rollback after failed debugger registration.
- Images are built once, on Linux, for x86_64 and AArch64.
- The same bytes then run on:
  - linux-x86_64 and windows-x86_64 (the x86-64 images);
  - linux-aarch64 and macos-arm64 (the AArch64 images).
- Each run covers arguments, thread-local storage, a callback into the image, and an image
  that another image needs.
- `okrun` refuses an unsigned image when a signature is required, an image with a changed
  byte, and an image signed by an untrusted key.
- An okb of both architectures runs on all four machines, through `okrun` and from memory
  (`okrun_run_okb_bytes`); `okld bundle check` and the ZIP tools accept it; a changed byte
  and an unsigned manifest under `--require-signature` are refused.
- A program of each system calls an image's library through `okrun_open_library`, and through
  the binding `openkal-bind` generates (including a callback); the boundary's refusals hold.
- Once an image is loaded, the runner holds no mapping of its own of the image or the okb it
  came from, only the segments that are the file's pages, and holds its segments once (Linux,
  from the process's mappings).
- An image at this boot's base, at its sealed base (`OKRUN_PLACE=sealed`), anywhere
  (`OKRUN_PLACE=0`) and left unplaced observes the same memory; two starts of a boot choose one
  base; placing a placed image changes no byte; a changed byte of a stored segment is refused by
  `okld check`, and a signed image is not placed.
- A snapshot is made once, a start uses it, a start whose named value differs and
  `OKRUN_SNAPSHOT=0` do not, and an image whose initialiser asks for the time is refused one,
  the marker naming the call.
- A compressed okb is checked by `okld bundle check`, runs on all four machines, expanding its
  image once into the cache, and a changed byte of it is refused; an economy start writes
  nothing to the runner's cache; `okrun cache` lists and removes what it keeps.
- An okb states its images' chunk digests, which okrun verifies on several contexts and
  `okld bundle check` beside the whole digest; a changed byte is refused by either.
- Asked to end, okrun names the openkal call each task of an image waits in, with the task's
  identity, and the program ends as the request would have ended it; an image that took the
  requests over is named the same and ends by itself, with its own status.
- An image starts itself and another image through the runner, each observing the vector its
  starter gave, and a program of the system as given, on all four machines; under a signature
  requirement the unsigned image it starts is refused as `kal_err_permission`, and a program that
  names no loader refuses the start of an image file as `kal_err_not_program`.
- libokld's SHA-256, CRC-32, ZIP reader and writer (with ZIP64) and manifest reader hold
  against their vectors and refusals.
- An image reads name servers from `/etc/resolv.conf` and a bundle of roots under `/etc/ssl`
  through the runner on all four machines (`examples/names`; on Windows the `/etc`
  openkal-windows supplies), and through each packaged runner of a release.

## License

Apache-2.0

## Symbols in a packaged debugger runner

A debugger locates the runner's JIT registration function and descriptor by
native symbols. A custom runner or carrier packaged with mcpp retains these
symbols with `--no-strip` or `[pack] strip = false`. The image's debug profile
controls its source information independently.

The precompiled-tools workflow preserves native symbols for okrun and checks
the unpacked Linux x86-64 package with nm, GDB and LLDB source stepping. Other
hosts retain their native execution smoke checks. A corrective binary candidate
uses an `asset_revision` filename suffix; its source tag and package version do
not change. The workflow refuses existing asset names and never replaces them.
