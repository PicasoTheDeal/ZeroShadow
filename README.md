[![CodeQL](https://github.com/PicasoTheDeal/ZeroShadow/actions/workflows/codeql.yml/badge.svg)](https://github.com/PicasoTheDeal/ZeroShadow/actions/workflows/codeql.yml)

# ZeroShadow

Attaches to a running Linux process with `ptrace`, steps it one instruction at a time, and raises an alert if the instruction pointer leaves the memory regions that were executable when it attached.

The idea is to notice when an exploit makes a program run code from the stack or heap. It is an early experiment, not a working defence. See [Limitations](#limitations).

## How it works

1. It checks that the binary you name is a valid ELF file with executable segments.
2. It attaches to the PID and reads the executable regions from `/proc/<pid>/maps`.
3. It steps the process with `PTRACE_SINGLESTEP`.
4. After each step it reads the registers and checks that `RIP` is inside one of those regions.
5. If it isn't, or the process hits a fatal signal such as `SIGSEGV`, it prints an alert and kills the process.

## Build

You need x86-64 Linux, a C++17 compiler and Make.

```bash
make ZeroShadow
```

Plain `make` fails at the moment, because it also tries to build two test files that are not in the repository.

## Run

```bash
./ZeroShadow <pid> <path-to-binary>
```

For example:

```bash
sleep 300 &
sudo ./ZeroShadow $! /usr/bin/sleep
```

Attaching usually needs root or `CAP_SYS_PTRACE`. **Only use it on processes you can afford to lose**, because an alert kills the target.

## Limitations

- **It can only attach to a running process.** There is no launch mode.
- **Only the main thread is followed at attach time.** Other threads that already exist are not checked.
- **New executable memory is not learned.** A library loaded after attaching, or JIT code, can cause a false alert.
- **The system call handling does not take effect yet.** The code for `rt_sigprocmask`, `mmap` and `mprotect` relies on syscall stops, which `PTRACE_SINGLESTEP` does not produce.
- **It cannot detect ROP or other code reuse**, because that runs code from regions that are allowed.
- Single-stepping makes the target very slow.
- There are no automated tests yet.

## Next steps

- Handle system calls so new executable mappings are tracked
- Attach to every existing thread through `/proc/<pid>/task`
- Add a launch mode
- Add a small vulnerable program and a test that proves detection works

## Layout

| Path | What it is |
| --- | --- |
| `src/main.cpp` | Command line |
| `src/elf_parser.cpp` | Reads executable segments from the ELF file |
| `src/tracer.cpp` | Attach, single-step loop and checks |

## Build log

Notes from when I built it: [start](https://t.me/Tetstack/313), [alpha](https://t.me/Tetstack/437).

## License

MIT, see [LICENSE](LICENSE).
