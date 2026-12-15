# Task A: Vulnerability Discovery and Remediation

**Vulnerability class:** CWE-121 (Stack-based Buffer Overflow) via CWE-787 (Out-of-bounds Write)
**Toolchain used:** `g++` in a `gcc:latest` Docker container

## 1. Files

| File                          | Purpose                                                                                                                                                                             |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vulnerable_code.cpp`       | Deliberately vulnerable login-name handler                                                                                                                                          |
| `vulnerable_code_fixed.cpp` | Remediated version using secure coding practices                                                                                                                                    |
| `struct_check.cpp`          | Standalone helper that prints `sizeof(LoginState)` and the `offsetof()` of each member, proving there is no padding between `name_buffer` and `is_authenticated` (Figure 1) |

## 2. The Vulnerability

`process_login()` copies an attacker-controlled command-line argument into a
fixed-size 64-byte stack buffer using `strcpy()`, which performs **no bounds
checking**:

```cpp
struct LoginState {
    char name_buffer[64];
    bool is_authenticated;
};

void process_login(const char *user_supplied_name) {
    LoginState state{};
    state.is_authenticated = false;
    std::strcpy(state.name_buffer, user_supplied_name); // no length check
    ...
    grant_access(state.is_authenticated);
}
```

`is_authenticated` is declared directly after `name_buffer` in the struct, so
on a typical compiler layout it occupies the very next byte in memory. Any
input longer than the buffer overwrites adjacent stack memory — in this case,
a security-critical flag that gates `grant_access()`. In a real system the
same primitive can overwrite saved registers or a return address, leading to
arbitrary code execution; this example uses an adjacent boolean so the impact
(an authentication bypass) is easy to observe and reason about without
needing shellcode.

## 3. Discovering the Flaw

### 3.1 Static inspection

The flaw is identifiable by inspection. Any use of `strcpy()` (or `gets`,
`sprintf` without a width limit, `strcat`) that writes attacker-controlled
input into a fixed-size `char[]` is a textbook CWE-120 / CWE-121 pattern:
`strcpy()` copies until it reaches a null byte in the source, with no regard
for the size of the destination. This is the category of defect that
pattern-based static-analysis tools (for example flawfinder, or Semgrep rules
for insecure C string functions) report by default. (A static-analysis scan
was not run for this submission — see section 7 for how it would strengthen the
evidence.)

### 3.2 Confirming exploitability via memory layout

Identifying the pattern is not the same as proving it is exploitable. To
confirm *why* this particular overflow bypasses authentication, the memory
layout was measured directly with `struct_check.cpp`:

```cpp
struct LoginState { char name_buffer[64]; bool is_authenticated; };
printf("sizeof(LoginState)=%zu\n", sizeof(LoginState));
printf("offsetof(name_buffer)=%zu\n", offsetof(LoginState, name_buffer));
printf("offsetof(is_authenticated)=%zu\n", offsetof(LoginState, is_authenticated));
```

Measured output:

```
sizeof(LoginState)=65
offsetof(name_buffer)=0
offsetof(is_authenticated)=64
```

This confirms there is **no padding** between the two members: `name_buffer`
holds indices `0..63`, and byte `64` of the struct is `is_authenticated`, so a
write to index `64` lands exactly on the flag. (Figure 1)

### 3.3 A note on undefined behaviour

Writing past the end of `name_buffer` is **undefined behaviour (UB)** under
the C++ standard, not a guaranteed, portable mechanism. "Landing exactly on
`is_authenticated`" is not a language guarantee; it is an artefact of *this*
compiler, *this* struct layout, and *this* build. The C++ standard does fix
the *order* of non-static data members (a compiler may not move
`is_authenticated` before `name_buffer`), but it does not fix the amount of
trailing padding, the surrounding stack layout, or how the generated code
reads the flag. A different ABI, a different target, or a higher optimisation
level could change the outcome — for example, at `-O2` a compiler may keep the
known-`false` flag in a register and never re-read the corrupted byte.

The offsets in section 3.2 are therefore reported as **empirical,
implementation-specific facts about this build**, used to make an inherently
undefined write reproducible enough to document — not as proof that the bug
behaves this way everywhere. The real vulnerability is the unbounded write
itself (CWE-121 / CWE-787), which is dangerous on *any* implementation; the
specific "flips the adjacent boolean" outcome is simply the most legible way
this UB happens to manifest here.

## 4. Exploiting the Flaw (Documented Evidence)

### 4.1 Build and compiler flags

```bash
g++ -g -O0 -fno-stack-protector -z execstack -no-pie \
    -o vulnerable_code vulnerable_code.cpp
```

This is a **data-only overwrite** — it corrupts a boolean already on the
stack, not injected code and not a return address — so not every protection
below is relevant to what the demonstration needs. Each flag is justified
individually rather than disabled as an unexplained block:

| Flag                     | Purpose                                                                                                                                                                                                                | Relevant to this programme?                                                                                                                                                                                                                                                                                                                                          |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-fno-stack-protector` | Disables the stack canary, which detects modification of stack memory between the local variables and the saved return address, aborting the program when the **affected function (`process_login`) returns**. | **Not required for this bypass (by reasoning).** `is_authenticated` sits *inside* the same struct as `name_buffer`, below the canary, and `grant_access()` is called *before* `process_login()` returns — so the forged decision is read before any canary check would run. The flag is kept only to present a consistently unprotected baseline. |
| `-no-pie`              | Disables Position-Independent Executables, which otherwise randomises the executable's base load address at each run (one component ASLR relies on; it is not ASLR in full).                                           | **Not required.** This demo never leaks or relies on an absolute address — the two members are found by their fixed relative offset within one stack frame, which `-no-pie` does not change. Included only for a deterministic, easy-to-read build.                                                                                                         |
| `-z execstack`         | Marks the stack executable, disabling the NX bit so code placed on the stack could run.                                                                                                                                | **Not relevant.** No shellcode is placed or executed; the payload is plain `'A'` bytes overwriting one boolean. NX only matters for control-flow-hijacking exploits that execute injected code — a different and more advanced attack than the one shown here.                                                                                              |

In short, none of the three flags is strictly necessary to reproduce this
authentication bypass. They are included together only to present a
legacy-style unprotected baseline, and `-no-pie` / `-z execstack` specifically
relax protections against a *different*, more severe class of exploit
(control-flow hijacking) that this demonstration does not attempt. (Figure 2)

### 4.2 Baseline behaviour (no attack)

```
$ ./vulnerable_code "Tamara"
Hello, Tamara
[grant_access] Access denied.
```

(Figure 3)

### 4.3 Exactly 64 characters — authentication remains denied

```
$ ./vulnerable_code "$(python3 -c 'print("A"*64, end="")')"
Hello, AAAA...AAAA   (64 'A's)
[grant_access] Access denied.
```

A 64-character input still triggers an out-of-bounds write: `strcpy()` appends
a terminating null at byte 64, which overlaps `is_authenticated`. That null
writes the value `0`, so the flag stays `false` and access is denied. This is
**not a safe boundary case** — it is a second instance of the same bug that
merely corrupts the flag to a value equivalent to "denied." (Figure 4)

### 4.4 One byte further (65 bytes) — authentication bypass

```
$ ./vulnerable_code "$(python3 -c 'print("A"*65, end="")')"
Hello, AAAA...AAAA   (65 'A's)
[grant_access] Access GRANTED.
$ echo $?
0
```

A 65-character name writes `'A'` (`0x41`, non-zero) into the
`is_authenticated` byte instead of a null terminator. `process_login()` never
sets this flag through any authentication logic — it is forged purely by
overflowing `name_buffer` by a single byte. **The program reports access
granted for a user who supplied no valid credentials**, with no crash and no
externally-visible error: a controlled, predictable corruption of program
state derived directly from the offsets measured in section 3.2 rather than from
trial and error. (Figure 5)

The result is specific to this build. Writing `0x41` directly into a C++
`bool` is not guaranteed by the standard to yield a valid `true`, and the null
written to byte 65 lies beyond the `LoginState` object entirely — both are
undefined behaviour (section 3.3). The successful bypass is therefore presented as an
empirical demonstration of memory corruption on this build, not a portable
exploitation guarantee.

## 5. The Fix

`vulnerable_code_fixed.cpp` removes the vulnerability class rather than
papering over this one input length:

1. **No fixed-size buffer to overflow.** `name_buffer[64]` + `strcpy()` is
   replaced with `std::string`, which manages and grows its own storage, so
   there is no adjacent stack memory for a long input to spill into. This
   closes off *this class* of fixed-buffer overflow — it is not a general
   guarantee of safe input handling. `std::string` will happily store a 10 MB
   value or a payload for a different vulnerability class (SQL or command
   injection downstream); memory safety at the storage layer says nothing
   about whether the *content* is safe to use elsewhere. That is why the fix
   is paired with explicit validation, not treated as sufficient alone.
2. **Explicit, auditable length validation.** Input is still bounded
   (`kMaxNameLength = 63`, mirroring the original intent), but violations are
   rejected via a thrown `std::invalid_argument` and a clean error path,
   instead of relying on undefined behaviour to "just not happen." Bounding
   length remains worthwhile even with a growable type: it enforces a
   deliberate business rule (a login name has a sane maximum) and gives the
   caller one predictable failure mode.
3. **Security state is separated from attacker-sized data.** The general
   principle carried into the fix is to never let unvalidated,
   variable-length input share a stack frame or struct with authorisation
   state, and never to let a trust decision be expressible as "whatever value
   happens to be in this byte." Invalid input is rejected before any further
   processing, and there is no path in which bytes copied from `argv` can be
   coerced into an authorisation decision; "no explicit grant" always resolves
   to "denied." This matters even in a memory-safe language — placing a trust
   decision next to attacker-controlled data invites exactly this class of bug.
4. **Defence in depth at compile time:**
   `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror` — so
   that a future regression is far more likely to be caught at compile time or
   to abort safely at runtime instead of corrupting memory silently.

### 5.1 Verifying the fix against the same payload

```bash
g++ -g -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    -Wall -Wextra -Werror \
    -o vulnerable_code_fixed vulnerable_code_fixed.cpp
```

(Figure 6)

```
$ ./vulnerable_code_fixed "$(python3 -c 'print("A"*65, end="")')"
Error: name exceeds maximum allowed length
$ echo $?
1

$ ./vulnerable_code_fixed "$(python3 -c 'print("A"*1000, end="")')"
Error: name exceeds maximum allowed length
$ echo $?
1
```

The exact payload that forged `Access GRANTED` in the vulnerable build
(Figure 7), and a payload over 15× larger (Figure 8), are both rejected
cleanly with a non-zero exit code signalling failure — the correct,
recoverable outcome for invalid input in security-relevant code. (The exit
code matters here as the distinguishing signal: the fixed build returns `1` on
bad input, whereas both a normal run and the original exploit returned `0`.)

## 6. Discussion / Limitations

- The exploit relies on undefined behaviour (section 3.3): the "overwrite the next
  byte and flip the boolean" outcome is a property of this build, not a
  portable guarantee. The underlying defect — an unbounded write past a
  fixed-size buffer — is dangerous regardless of how any compiler realises it.
- This demonstration corrupts an adjacent `bool` for clarity. The same
  unbounded `strcpy` primitive, in a different stack layout, can overwrite
  saved registers or a return address — the basis of classic
  control-flow-hijacking exploits. The impact shown here is a conservative,
  easily-verifiable instance of a far more serious bug class.
- No single compiler mitigation is a substitute for fixing the defect. A stack
  canary would not be expected to stop this *data-only, intra-struct*
  overwrite, because the corrupted byte is adjacent to the buffer inside the
  same struct and the decision is read before the function returns. By
  contrast, `_FORTIFY_SOURCE` (enabled by default at `-O2` on modern Ubuntu)
  knows the compile-time size of `name_buffer` and would be expected to replace
  `strcpy` with a size-checked variant that aborts. This reasoning is not
  verified in this submission; section 7 lists it as a concrete next step. The point
  stands either way: mitigations reduce exploitability of particular
  techniques but do not remove the underlying unsafe operation — which is what
  the fix in section 5 does.
- `std::string` is not a universal fix for every memory-safety issue (it does
  not address logic errors, integer overflows elsewhere, or use-after-free of
  other objects) — it specifically closes off *this* class of fixed-buffer
  overflow.
- The sustainable direction is to prevent the class entirely: memory-safe
  languages (e.g. Rust) for new code, guideline-driven bans on unsafe C string
  functions (SEI CERT STR31-C), fuzzing (libFuzzer / AFL++) to find such bugs
  automatically, and enabling hardening by default (`-fhardened`,
  `-D_GLIBCXX_ASSERTIONS`, full RELRO) rather than relying on a developer to
  remember each flag.

## 8. Evidence Index

| Figure | File                           | What it shows                                                                                                                                             |
| ------ | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1      | `01-struct-offsets.png`      | `struct_check` output: `sizeof(LoginState)=65`, `offsetof(name_buffer)=0`, `offsetof(is_authenticated)=64` — the basis for the byte-64 overwrite |
| 2      | `02-vulnerable-build.png`    | Vulnerable build command (`-fno-stack-protector -z execstack -no-pie`) and resulting binary via `ls -la`                                              |
| 3      | `03-baseline-run.png`        | Baseline run with a valid short input (`"Tamara"`) — `Access denied.`                                                                                |
| 4      | `04-boundary-64bytes.png`    | Exactly 64 characters — the null terminator corrupts the flag to zero, access remains denied (still an out-of-bounds write)                              |
| 5      | `05-exploit-65bytes.png`     | The exploit: 65 bytes — `Access GRANTED.`, the authentication bypass via single-byte overwrite                                                         |
| 6      | `06-fixed-build.png`         | Fixed build command with hardening flags (`-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror`)                                         |
| 7      | `07-fix-blocks-exploit.png`  | Fixed binary given the exact 65-byte payload that previously forged access — rejected, `echo $?` → `1`                                              |
| 8      | `08-fix-oversized-input.png` | Fixed binary given a 1000-byte payload (15× larger) — rejected the same way, confirming the class is removed, not one input length patched              |

## References

- [CWE-121: Stack-based Buffer Overflow](https://cwe.mitre.org/data/definitions/121.html)
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
- [SEI CERT STR31-C: Guarantee that storage for strings has sufficient space for character data and the null terminator](https://wiki.sei.cmu.edu/confluence/display/c/STR31-C.+Guarantee+that+storage+for+strings+has+sufficient+space+for+character+data+and+the+null+terminator)
- [GCC Instrumentation Options (stack protector)](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html)