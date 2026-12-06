# Task A: Vulnerability Discovery and Remediation

**Module:** 7021SCN Software Security — Coursework
**Vulnerability class:** CWE-121 (Stack-based Buffer Overflow) via CWE-787 (Out-of-bounds Write)

## 1. Files

| File | Purpose |
|---|---|
| `vulnerable_code.cpp` | Deliberately vulnerable login-name handler |
| `vulnerable_code_fixed.cpp` | Remediated version using secure coding practices |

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

Static inspection flags this immediately: any use of `strcpy()` (or
`gets`, `sprintf` without a width limit, `strcat`) against a fixed-size
`char[]` with attacker-controlled input is a textbook CWE-120/CWE-121
pattern. This is exactly the class of bug tools like Semgrep/cppcheck flag
by default (`strcpy-usage`, `insecureCmdLineBufferOverflow` type rules).

To confirm *exploitability* rather than just flag the pattern, the memory
layout was checked directly:

```cpp
struct LoginState { char name_buffer[64]; bool is_authenticated; };
printf("sizeof(LoginState)=%zu\n", sizeof(LoginState));
printf("offsetof(name_buffer)=%zu\n", offsetof(LoginState, name_buffer));
printf("offsetof(is_authenticated)=%zu\n", offsetof(LoginState, is_authenticated));
```

Output:

```
sizeof(LoginState)=65
offsetof(name_buffer)=0
offsetof(is_authenticated)=64
```

This confirms there is **no padding** between the two members: byte 64 of
the struct is `is_authenticated`. `name_buffer` holds indices `0..63`, so any
write to index `64` lands exactly on the flag.

## 4. Exploiting the Flaw (Documented Evidence)

### 4.1 Build (protections deliberately disabled, lab-only)

```bash
g++ -g -O0 -fno-stack-protector -z execstack -no-pie \
    -o vulnerable_code vulnerable_code.cpp
```

Stack canaries, ASLR mitigation (`-no-pie`) and NX are disabled purely to
reproduce the bug the way it behaved on classic/undefended toolchains — on a
default modern Ubuntu build, `-fstack-protector-strong` is on by default and
would likely abort the program (`*** stack smashing detected ***`) rather
than silently corrupting the flag, which is itself an important part of
understanding *why* these mitigations exist (see §6).

### 4.2 Baseline behaviour (no attack)

```
$ ./vulnerable_code "Tamara"
Hello, Tamara
[grant_access] Access denied.
```

### 4.3 Exactly filling the buffer (64 bytes) — flag unaffected

```
$ ./vulnerable_code "$(python3 -c 'print("A"*64, end="")')"
Hello, AAAA...AAAA   (64 'A's)
[grant_access] Access denied.
```

`strcpy` null-terminates after the 64th character, so the terminator lands on
byte 64 — i.e. it writes `0x00` into `is_authenticated`, which evaluates as
`false`. This confirms the offset model from §3 and is a useful boundary
case to show deliberate, not accidental, exploitation.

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
externally-visible error. This is the concrete, reproducible proof of
exploitation required for this task: a controlled, predictable corruption of
program state via unchecked input length, derived directly from the
offsets measured in §3 rather than trial and error.

## 5. The Fix

`vulnerable_code_fixed.cpp` removes the vulnerability class rather than
papering over this one input length:

1. **No fixed-size buffer to overflow.** `name_buffer[64]` + `strcpy()` is
   replaced with `std::string`, which owns and grows its own heap storage,
   so there is no adjacent stack memory for a long input to spill into.
2. **Explicit, auditable length validation.** Input is still bounded
   (`kMaxNameLength = 63`, mirroring the original intent) but violations are
   rejected via a thrown `std::invalid_argument` and a clean error path,
   instead of relying on undefined behaviour to "just not happen."
3. **Security state is no longer colocated with raw, attacker-sized data.**
   `is_authenticated` is only ever set by this struct's own default
   initialiser in this example; the general principle carried into the fix
   is to never let unvalidated, variable-length input share a stack frame or
   struct with control-flow/authorisation state.
4. **Defence in depth at compile time:**
   `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror` — so
   that even a future regression is far more likely to be caught at compile
   time or to abort safely at runtime instead of corrupting memory silently.

### 5.1 Verifying the fix against the same payload

```bash
g++ -g -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra \
    -o vulnerable_code_fixed vulnerable_code_fixed.cpp
```

```
$ ./vulnerable_code_fixed "Alice"
Hello, Alice
[grant_access] Access denied.
$ echo $?
0

$ ./vulnerable_code_fixed "$(python3 -c 'print("A"*65, end="")')"
Error: name exceeds maximum allowed length
$ echo $?
1

$ ./vulnerable_code_fixed "$(python3 -c 'print("A"*1000, end="")')"
Error: name exceeds maximum allowed length
$ echo $?
1
```

The exact payload that forged `Access GRANTED` in the vulnerable build, and
a payload over 15x larger, are both rejected cleanly with no memory
corruption and a non-zero exit code signalling failure — the correct,
recoverable outcome for invalid input in security-relevant code.

## 6. Discussion / Limitations

- This demonstration corrupts an adjacent `bool` for clarity. The same
  unbounded `strcpy` primitive, in a different stack layout, can overwrite
  saved registers or a return address, which is the basis of classic
  control-flow-hijacking exploits — the impact shown here is a conservative,
  easily-verifiable instance of a much more serious bug class.
- The build flags used to reproduce the bug (`-fno-stack-protector`,
  `-no-pie`, `-z execstack`) are **not** representative of a default modern
  toolchain. On Ubuntu 24.04 with default flags, `-fstack-protector-strong`
  is already enabled, and this same `strcpy` would likely be caught by a
  stack canary (`*** stack smashing detected ***`, program aborts) rather
  than silently flipping the flag. That is an important finding in its own
  right: compiler mitigations reduce exploitability but do not fix the
  underlying defect — the fixed version removes the defect itself rather
  than relying on a mitigation to catch it at runtime.
- `std::string` is not a universal fix for every memory-safety issue (e.g.
  it does not protect against logic errors, integer overflows elsewhere in
  a program, or use-after-free of other objects) — it specifically closes
  off *this* class of fixed-buffer overflow.

## 7. How to Reproduce

```bash
# Vulnerable build (protections off, lab use only)
g++ -g -O0 -fno-stack-protector -z execstack -no-pie -o vulnerable_code vulnerable_code.cpp
./vulnerable_code "$(python3 -c 'print("A"*65, end="")')"   # -> Access GRANTED

# Fixed build (protections on)
g++ -g -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror -o vulnerable_code_fixed vulnerable_code_fixed.cpp
./vulnerable_code_fixed "$(python3 -c 'print("A"*65, end="")')"   # -> rejected, exit 1
```


